package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// A community string can be read by whoever gets it. So gear in a management network that has nothing better is never read
// by itself, unless an administrator has said so of the whole network: see wantsV2C. Otherwise, somebody presses for each device,
// with the password, and that's for the one with that MAC address. Behind a router
// where nobody sees MAC addresses, it's for whoever has the address, until that hasn't answered for a week: see mayuse.AddressOver.

// v2cReader is an eye of a management network that could read an address there.
type v2cReader struct {
	id, name     string
	letIn, ready bool
	attached     []netip.Prefix
}

// v2cIn returns the logins of a management network with SNMPv2c, and its eyes.
func v2cIn(ctx context.Context, q db.Querier, orgID string, m *apiv1.ManagementNetwork) (logins []*apiv1.Named, eyes []v2cReader, err error) {
	rows, _ := q.Query(ctx, `SELECT x.login_id, x.name FROM management_network_logins l JOIN snmp_logins x USING (org_id, login_id)
		WHERE l.org_id = $1 AND l.management_network_id = $2 AND x.version = 'v2c' ORDER BY l.place`, orgID, m.GetManagementNetworkId())
	if logins, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Named, error) {
		n := &apiv1.Named{}
		return n, row.Scan(&n.Id, &n.Name)
	}); err != nil {
		return nil, nil, fmt.Errorf("reading the logins of a management network: %w", err)
	}
	if len(logins) == 0 {
		return nil, nil, nil
	}
	rows, _ = q.Query(ctx, `SELECT e.eye_id, e.name, EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved),
			EXISTS (SELECT 1 FROM eye_addresses a WHERE a.org_id = $1 AND a.eye_id = e.eye_id),
			ARRAY(SELECT r.cidr FROM ranges r WHERE r.org_id = $1 AND r.eye_id = e.eye_id AND r.address_space_id = $3 AND r.kind = 'attached')
		FROM management_network_eyes n JOIN eyes e USING (org_id, eye_id) WHERE n.org_id = $1 AND n.management_network_id = $2 ORDER BY e.eye_id COLLATE "C"`,
		orgID, m.GetManagementNetworkId(), m.GetSettings().GetAddressSpaceId())
	if eyes, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (e v2cReader, err error) {
		err = row.Scan(&e.id, &e.name, &e.letIn, &e.ready, &e.attached)
		return e, err
	}); err != nil {
		return nil, nil, fmt.Errorf("reading the eyes of a management network: %w", err)
	}
	return logins, eyes, nil
}

// readerFor chooses the eye for an address: one that's let in and says where it is, and of those, one that's in the same
// network, because it checks who has the address right before it sends.
func readerFor(eyes []v2cReader, ip netip.Addr) (best v2cReader, near bool) {
	rank := func(e v2cReader) (n int) {
		if e.letIn {
			n += 4
		}
		if e.ready {
			n += 2
		}
		if e.near(ip) {
			n++
		}
		return n
	}
	for i, e := range eyes {
		if i == 0 || rank(e) > rank(best) {
			best = e
		}
	}
	return best, best.near(ip)
}

func (e v2cReader) near(ip netip.Addr) bool {
	return slices.ContainsFunc(e.attached, func(n netip.Prefix) bool { return n.Contains(ip) })
}

// noMACThere is what's said if nobody can tell for whom a press would be.
const (
	noMACThere     = "nobody has seen yet which MAC address it has, and a community string is only for one device"
	noMACThereHelp = "wait until the eye in its network has seen it"
)

// offerV2C says of what isn't read whether somebody can have it read over SNMPv2c, and what that gives away.
// It leaves out what's only there because it's in the network, if it can't be meant.
func (s infrastructureService) offerV2C(ctx context.Context, tx pgx.Tx, orgID string, n *gearNetwork, list []*find) ([]*find, error) {
	m := n.ManagementNetwork
	logins, eyes, err := v2cIn(ctx, tx, orgID, m)
	if err != nil || len(logins) == 0 || len(eyes) == 0 || !s.cfg.ReadsGear {
		return list, err
	}
	again, err := s.waitAgain(ctx, tx, orgID, n, list)
	if err != nil {
		return nil, err
	}
	// Gear with nothing but SNMPv2c doesn't answer over SNMPv3 at all, or it answers the first question and then knows no
	// such user. So those that a login for SNMPv3 has got nowhere with are the ones that this is for.
	open := func(f *find) bool {
		switch {
		case f.GetRecord() != nil:
			return again[f.GetRecord().GetId()] != ""
		case f.trace.moved() && !f.wasOpen && !f.home && f.engineOf == nil && len(n.excludedOf(f, n.choice(f))) == 0:
			return true
		case f.wasOpen, f.home, f.trace != nil, f.engineOf != nil:
			// Something has signed there, or it may be one that has. It isn't settled which one, so nothing goes there that
			// anybody could read.
			return false
		case f.other && !slices.ContainsFunc(f.Marks, networkMarked):
			return false // a printer or a phone would only get the community string
		case len(n.excludedOf(f, n.choice(f))) > 0:
			return false // whoever excludes one of its addresses means the whole device
		}
		return slices.Contains([]apiv1.GearState{
			apiv1.GearState_GEAR_STATE_WAITS, apiv1.GearState_GEAR_STATE_LEFT_ALONE, apiv1.GearState_GEAR_STATE_UNREACHABLE, apiv1.GearState_GEAR_STATE_REFUSED, apiv1.GearState_GEAR_STATE_NOT_WANTED,
		}, f.GetState())
	}
	var ips []netip.Addr
	for _, f := range list {
		if f.GetRecord() == nil || open(f) {
			ips = append(ips, f.at...)
			if f.readAt.IsValid() {
				ips = append(ips, f.readAt)
			}
		}
	}
	space := m.GetSettings().GetAddressSpaceId()
	about, err := mayuse.AtAddresses(ctx, tx, orgID, space, ips)
	if err != nil {
		return nil, err
	}
	who, err := mayuse.WhoIsAt(ctx, tx, orgID, space, ips)
	if err != nil {
		return nil, err
	}
	meant := func(f *find) bool {
		if len(f.Marks) != 1 || f.Marks[0] != apiv1.GearMark_GEAR_MARK_IN_NETWORK {
			return true
		}
		return !slices.ContainsFunc(f.at, func(at netip.Addr) bool { a := about[at]; return a.Excluded || a.OurOwn || a.Virtual })
	}
	for _, f := range list {
		if !open(f) {
			continue
		}
		// One address that it can be read at is enough. If there's none, the first one's reason is as good as any.
		at, by := f.at, eyes
		if f.GetRecord() != nil {
			// It has an address and an eye already, and those are what a press is for.
			at = []netip.Addr{f.readAt}
			by = slices.DeleteFunc(slices.Clone(eyes), func(e v2cReader) bool { return e.id != again[f.GetRecord().GetId()] })
			if len(by) == 0 {
				continue // that eye isn't one of the network's any more, so another one takes over within a minute
			}
		}
		for i, at := range at {
			there := who[at]
			if there.MAC == nil && f.trace.moved() {
				// Ingest makes no device of a MAC address that a switch has elsewhere, so nobody else knows that it's here.
				if there.MAC, err = net.ParseMAC(f.trace.mac); err != nil {
					return nil, fmt.Errorf("reading the MAC address of a device that has moved: %w", err)
				}
			}
			offer := offerAt(about[at], there, at, by)
			if who[at].MAC == nil && f.trace.moved() && offer.GetRouted() && offer.GetCannot() == "" {
				offer.Cannot, offer.Help = mayuse.MACNotSeen.Because(mayuse.About{V2C: true}), mayuse.MACNotSeen.Help(mayuse.About{V2C: true})
			}
			if i == 0 || offer.GetCannot() == "" {
				offer.Logins, f.V2C = logins, offer
			}
			if offer.GetCannot() == "" {
				break
			}
		}
		n.silentWords(f)
		n.elsewhereWords(f)
		n.heldWords(f)
	}
	return slices.DeleteFunc(list, func(f *find) bool { return f.GetRecord() == nil && !meant(f) }), nil
}

// waitAgain says of gear that was read after a press that it waits for another one, and gives the eyes of those: the press for
// its address is over, somebody sees now which MAC address it has, or other hardware answers. If somebody has chosen since to
// leave it alone, or has deleted it before a restore, it says that.
func (s infrastructureService) waitAgain(ctx context.Context, tx pgx.Tx, orgID string, n *gearNetwork, list []*find) (map[string]string, error) {
	again := map[string]string{}
	if !slices.ContainsFunc(list, func(f *find) bool { return f.GetRecord() != nil }) {
		return again, nil
	}
	all, err := mayuse.Facts(ctx, tx, orgID, "")
	if err != nil {
		return nil, err
	}
	for _, d := range all {
		why := mayuse.May(d.Asked)
		if d.ByHand || d.Login != mayuse.V2C || why != mayuse.V2CWaits && why != mayuse.NoApprovedMAC && why != mayuse.AddressOver && why != mayuse.OtherHardware && why != mayuse.NoGear && why != mayuse.Deleted {
			continue
		}
		if i := slices.IndexFunc(list, func(f *find) bool { return f.GetRecord().GetId() == d.ID }); i >= 0 {
			about := mayuse.About{V2C: true}
			list[i].State, list[i].Why, list[i].Help, again[d.ID] = apiv1.GearState_GEAR_STATE_WAITS, why.Because(about), why.Help(about), d.Eye
			if why == mayuse.Deleted {
				list[i].State, list[i].Help = apiv1.GearState_GEAR_STATE_NOT_WANTED, "have it read after all"
			} else if n.choice(list[i]).wanted == "leave" {
				list[i].State, list[i].Why, list[i].Help = apiv1.GearState_GEAR_STATE_NOT_WANTED, "somebody has chosen to leave it alone", "have it read again"
			}
		}
	}
	return again, nil
}

func offerAt(a mayuse.Asked, who mayuse.Seen, at netip.Addr, eyes []v2cReader) *apiv1.Gear_V2C {
	eye, near := readerFor(eyes, at)
	out := &apiv1.Gear_V2C{IpAddress: at.String(), Eye: &apiv1.Named{Id: eye.id, Name: eye.name}, Routed: !near, AnswersV3: who.AnswersV3}
	a.Login, a.Port, a.Pressed, a.Marked, a.TookV3 = mayuse.V2C, mayuse.Port, true, true, who.TookV3
	a.EyeLetIn, a.EyeSaysWhere, a.Network = eye.letIn, eye.ready, &mayuse.Network{HasLogin: true, HasEye: true}
	why := mayuse.May(a)
	switch {
	case why != mayuse.Yes:
		out.Cannot, out.Help = why.Because(mayuse.About{V2C: true}), why.Help(mayuse.About{V2C: true})
	case who.MAC == nil && !who.Attached:
		out.ForAddress = true
	case who.MAC == nil:
		out.Cannot, out.Help = noMACThere, noMACThereHelp
	default:
		out.Mac = who.MAC.String()
	}
	return out
}

// chosen is one of the devices of a press: as it was shown, and as it's in the list now.
type chosen struct {
	at        netip.Addr
	mac       string
	leave     bool // it isn't to be read
	by        string
	routed    bool
	byItself  bool // nobody has pressed for just this one: see wantsV2C
	gear      *find
	id, name  string
	eye       *apiv1.Named
	is        bool // it's among what's read already
	why, help string
	before    pressed // for one that is
}

// pressed is what's written down of a press.
type pressed struct {
	macs           []string
	address, other *time.Time
	approved       time.Time
	attached       bool
	itself         bool
	stopped        string
	movedAfter     int64
}

func (c *chosen) no(why, help string) { c.why, c.help = why, help }

const lookAgainHelp = "look at the list again"

func checkChoices(read, leave []*apiv1.ReadGearOverV2CRequest_Choice) ([]*chosen, error) {
	choices := slices.Concat(read, leave)
	if len(choices) == 0 || len(choices) > maxGear {
		return nil, refuse(connect.CodeInvalidArgument, "choose the devices that are to be read, %d at most", maxGear)
	}
	seen := map[netip.Addr]bool{}
	all := make([]*chosen, 0, len(choices))
	for i, o := range choices {
		at, err := netip.ParseAddr(o.GetIpAddress())
		if err != nil {
			return nil, refuse(connect.CodeInvalidArgument, "%q isn't an IP address, such as 192.0.2.1", o.GetIpAddress())
		}
		c := &chosen{at: at.Unmap(), leave: i >= len(read), by: o.GetEyeId(), routed: o.GetRouted()}
		if seen[c.at] {
			return nil, refuse(connect.CodeInvalidArgument, "%s is there twice", c.at)
		}
		seen[c.at] = true
		if o.GetMac() != "" {
			if c.mac, err = parseUnicastMAC(o.GetMac()); err != nil {
				return nil, err
			}
		}
		all = append(all, c)
	}
	return all, nil
}

// ReadGearOverV2C implements the service.
func (s infrastructureService) ReadGearOverV2C(ctx context.Context, req *connect.Request[apiv1.ReadGearOverV2CRequest]) (*connect.Response[apiv1.ReadGearOverV2CResponse], error) {
	who, login := caller(ctx), req.Msg.GetLoginId()
	if !s.cfg.ReadsGear {
		return nil, refuse(connect.CodeFailedPrecondition, "%s", gearIsOnlyListed)
	}
	if _, err := checkChoices(req.Msg.GetChoices(), req.Msg.GetLeave()); err != nil {
		return nil, err
	}
	resp := &apiv1.ReadGearOverV2CResponse{}
	gearChanged := false
	err := s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		// It can be the second try. What the first one has noted beside each choice doesn't count any more.
		gearChanged = false
		all, err := checkChoices(req.Msg.GetChoices(), req.Msg.GetLeave())
		if err != nil {
			return err
		}
		m, err := getManagementNetwork(ctx, tx, who.orgID, req.Msg.GetManagementNetworkId())
		if err != nil {
			return err
		}
		if m.GetLeftAloneAt() != nil {
			return errNetworkChanged
		}
		logins, _, err := v2cIn(ctx, tx, who.orgID, m)
		if err != nil {
			return err
		}
		l := slices.IndexFunc(logins, func(l *apiv1.Named) bool { return l.GetId() == login })
		if l < 0 && (login != "" || len(req.Msg.GetChoices()) > 0) {
			return refuse(connect.CodeInvalidArgument, "choose a login of this network that has SNMPv2c")
		}
		if err := s.shownAs(ctx, tx, who.orgID, m, req.Msg.GetNetworkRevision(), login, all); err != nil {
			return err
		}
		if err := s.press(ctx, tx, who.orgID, m, login, all); err != nil {
			return err
		}
		if err := s.takeBack(ctx, tx, who.orgID, all); err != nil {
			return err
		}
		resp.Reading, resp.NotRead = 0, nil
		var eyes []string
		alone := 0
		for _, c := range all {
			if c.why != "" {
				resp.NotRead = append(resp.NotRead, &apiv1.ReadGearOverV2CResponse_NotRead{IpAddress: c.at.String(), Why: c.why, Help: c.help})
				continue
			}
			wanted := "" // it has a record now, and what was said before is over
			if c.leave {
				wanted = "leave"
			} else if len(c.gear.deleted) > 0 {
				// Somebody has deleted it, and wants it after all. That's meant for all of it, wherever it is.
				if tag, err := tx.Exec(ctx, chooseAgain, who.orgID, c.gear.deleted); err != nil {
					return fmt.Errorf("having deleted gear read again: %w", err)
				} else if tag.RowsAffected() > 0 {
					gearChanged = true
				}
			}
			if err := s.remember(ctx, tx, who.orgID, m.GetManagementNetworkId(), c.gear, wanted, false, who.id); err != nil {
				return err
			}
			if c.leave {
				alone++
				continue
			}
			resp.Reading++
			eyes = append(eyes, c.eye.GetId())
			about := facts{"address": c.at.String(), "mac": c.mac, "network": m.GetSettings().GetCidr(), "eye": c.eye.GetName(), "login": logins[l].GetName()}
			if err := s.record(ctx, tx, logged{"switch.read_by_press", c.id, c.name, compare(nil, about)}); err != nil {
				return err
			}
		}
		if alone > 0 {
			if err := s.record(ctx, tx, logged{"management_network.gear_chosen", m.GetManagementNetworkId(), m.GetSettings().GetCidr(), map[string]any{"read": len(eyes), "left_alone": alone}}); err != nil {
				return err
			}
		}
		if len(eyes) == 0 {
			if alone == 0 {
				leaveOut(ctx)
			}
			return nil
		}
		return s.tellPollers(ctx, tx, who.orgID, eyes...)
	})
	if err != nil {
		return nil, err
	}
	if gearChanged {
		s.syncDeletedGear(ctx, who.orgID)
	}
	s.log.InfoContext(ctx, "had gear read over SNMPv2c", "management_network", req.Msg.GetManagementNetworkId(), "devices", resp.GetReading(), "not_read", len(resp.GetNotRead()), "login", login, "by", who.id)
	return connect.NewResponse(resp), nil
}

// shownAs finds each device in the list as it is now, and says no to those that aren't as they were shown.
func (s infrastructureService) shownAs(ctx context.Context, tx pgx.Tx, orgID string, m *apiv1.ManagementNetwork, revision, login string, all []*chosen) error {
	n, err := s.loadGearNetwork(ctx, tx, orgID, m, &gearRound{})
	if err != nil {
		return err
	}
	if n.revision() != revision {
		return errNetworkChanged
	}
	list, err := s.gearIn(ctx, tx, orgID, n)
	if err != nil {
		return err
	}
	if list, err = s.offerV2C(ctx, tx, orgID, n, list); err != nil {
		return err
	}
	at := map[string]*find{}
	for _, g := range list {
		if g.GetV2C() != nil {
			at[g.GetV2C().GetIpAddress()] = g
		}
	}
	for _, c := range all {
		if c.gear = at[c.at.String()]; c.gear == nil {
			c.no("nothing there waits for this any more", lookAgainHelp)
			continue
		}
		offer := c.gear.GetV2C()
		switch {
		case !c.leave && !n.allows(c.by, login):
			c.no("this eye no longer uses this login here", lookAgainHelp)
		case !c.leave && offer.GetCannot() != "":
			c.no(offer.GetCannot(), offer.GetHelp())
		case offer.GetMac() != c.mac:
			c.no("it isn't as it was in the list any more who has the address", lookAgainHelp)
		case !c.leave && (offer.GetEye().GetId() != c.by || offer.GetRouted() != c.routed):
			c.no("another eye would read it now than the one in the list, or that eye can't check any more who has the address", lookAgainHelp)
		default:
			c.eye = offer.GetEye()
		}
	}
	return nil
}

// press writes down that these devices are read from now on. What only speaks against one of them doesn't hold up the others.
func (s infrastructureService) press(ctx context.Context, tx pgx.Tx, orgID string, m *apiv1.ManagementNetwork, login string, all []*chosen) error {
	if !slices.ContainsFunc(all, func(c *chosen) bool { return c.why == "" && !c.leave }) {
		return nil
	}
	p, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return err
	}
	a := &access{login: login}
	if err := s.useLogin(ctx, tx, orgID, a); err != nil {
		return err
	}
	for _, c := range all {
		if c.why != "" || c.leave {
			continue
		}
		err := pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error { // a savepoint
			if c.is = c.gear.GetRecord() != nil; c.is {
				return s.pressAgain(ctx, tx, orgID, login, c)
			}
			return s.pressFirst(ctx, tx, orgID, m, p, a, c)
		})
		if says := (*connect.Error)(nil); errors.As(err, &says) {
			c.no(says.Message(), lookAgainHelp)
		} else if err != nil {
			return err
		}
	}
	return nil
}

// pressFirst makes the record of a device that has none.
func (s infrastructureService) pressFirst(ctx context.Context, tx pgx.Tx, orgID string, m *apiv1.ManagementNetwork, p *plan, a *access, c *chosen) error {
	var err error
	if c.name, err = freeGearName(ctx, tx, orgID, c.gear.GetName(), c.at.String()); err != nil {
		return err
	}
	d, err := checkInfrastructure(&apiv1.InfrastructureSettings{
		Name: c.name, Address: c.at.String(), SiteId: m.GetSettings().GetSiteId(), AddressSpaceId: m.GetSettings().GetAddressSpaceId(), PollerEyeId: c.eye.GetId(),
	})
	if err != nil {
		return err
	}
	c.id = db.NewID()
	d.id = c.id
	if err := d.placeIn(ctx, tx, orgID, p); err != nil {
		return err
	}
	if err := s.save(ctx, tx, orgID, &d, a); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET by_network = true WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, c.id); err != nil {
		return fmt.Errorf("noting why a device is read: %w", err)
	}
	return s.notePress(ctx, tx, orgID, c)
}

// pressAgain is for a device that was read after a press before.
func (s infrastructureService) pressAgain(ctx context.Context, tx pgx.Tx, orgID, login string, c *chosen) error {
	c.id, c.eye = c.gear.GetRecord().GetId(), &apiv1.Named{}
	var has string
	var at netip.Addr
	if err := tx.QueryRow(ctx, `SELECT d.name, d.address, coalesce(CASE WHEN s.login_copy = s.credentials THEN s.login_id END, ''), e.eye_id, e.name,
			s.approved_macs::text[], s.pressed_address_at, d.other_at, s.address_approved_at, s.pressed_attached, s.sent_by_itself, s.stopped_by_itself, d.moved_after FROM infrastructure_devices d
		JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) JOIN eyes e ON e.org_id = d.org_id AND e.eye_id = d.poller_eye_id
		WHERE d.org_id = $1 AND d.infrastructure_device_id = $2`, orgID, c.id).Scan(&c.name, &at, &has, &c.eye.Id, &c.eye.Name,
		&c.before.macs, &c.before.address, &c.before.other, &c.before.approved, &c.before.attached, &c.before.itself, &c.before.stopped, &c.before.movedAfter); err != nil {
		return fmt.Errorf("reading a device that waits for a press: %w", err)
	}
	switch {
	case has != login:
		return refuse(connect.CodeFailedPrecondition, "it has another login, which can be changed on its own page")
	case at.Unmap() != c.at:
		return refuse(connect.CodeFailedPrecondition, "it's read at %s", at.Unmap())
	}
	return s.notePress(ctx, tx, orgID, c)
}

// notePress writes down whom a press is for: the MAC address that was shown, whoever turns up there in this very moment, or
// without one, whoever has the address.
func (s infrastructureService) notePress(ctx context.Context, tx pgx.Tx, orgID string, c *chosen) error {
	// What was read under a config from before that is of whoever was there then. The eye's clock can be wrong, so it doesn't go by that.
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices d SET moved_after = greatest(d.moved_after, (SELECT max(e.version) FROM eye_configs e WHERE e.org_id = $1 AND e.eye_id = d.poller_eye_id))
		WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND $3`, orgID, c.id, c.is); err != nil {
		return fmt.Errorf("noting from which config on a press counts: %w", err)
	}
	if err := otherIsWanted(ctx, tx, orgID, c.id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET approved_macs = CASE WHEN $3 = '' THEN '{}'::macaddr[] ELSE ARRAY[nullif($3, '')::macaddr] END,
			pressed_address_at = CASE WHEN $3 = '' THEN $4::timestamptz END, address_approved_at = $4, pressed_attached = $5, first_look = $6, sent_by_itself = $6, stopped_by_itself = ''
		WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, c.id, c.mac, s.now(), !c.routed, c.byItself); err != nil {
		return fmt.Errorf("noting whom a press is for: %w", err)
	}
	return nil
}

// otherIsWanted is for when somebody has said that a device may be read over SNMPv2c, although other hardware has answered there.
// It writes the device, so it comes before anything that's written about its login. See internal/db/lock_order.go.
func otherIsWanted(ctx context.Context, tx pgx.Tx, orgID, id string) error {
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET other_at = NULL WHERE org_id = $1 AND infrastructure_device_id = $2 AND displaced_at IS NULL AND other_at IS NOT NULL`, orgID, id); err != nil {
		return fmt.Errorf("noting that other hardware may be read: %w", err)
	}
	return nil
}

// takeBack undoes a press if the login wouldn't be in the eye's config after it. What decides that is asked once more, about
// what has just been written. One that was read before is as it was, or nobody could tell any more why it had stopped.
func (s infrastructureService) takeBack(ctx context.Context, tx pgx.Tx, orgID string, all []*chosen) error {
	facts, err := mayuse.Facts(ctx, tx, orgID, "")
	if err != nil {
		return err
	}
	asked := map[string]mayuse.Asked{}
	for _, d := range facts {
		asked[d.ID] = d.Asked
	}
	for _, c := range all {
		if c.why != "" || c.leave {
			continue
		}
		a, known := asked[c.id]
		why := mayuse.NotNamed
		if known {
			if a.Deleted && !c.byItself && len(c.gear.deleted) > 0 {
				// Somebody pressed for this very deleted switch, and ReadGearOverV2C is about to delete c.gear.deleted
				// once takeBack keeps it. Only fail for a concurrent deletion not in c.gear.deleted.
				var otherDeleted bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices d, `+mayuse.DeletedAt("d")+` g (id)
					WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND g.id <> ALL ($3))`, orgID, c.id, c.gear.deleted).Scan(&otherDeleted); err != nil {
					return fmt.Errorf("checking whether something else was deleted: %w", err)
				}
				a.Deleted = otherDeleted
			}
			why = mayuse.May(a)
		}
		if why == mayuse.Yes {
			continue
		}
		c.no(why.Because(mayuse.About{V2C: true}), why.Help(mayuse.About{V2C: true}))
		if !c.is {
			if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, c.id); err != nil {
				return fmt.Errorf("taking back a press: %w", err)
			}
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET other_at = $3, moved_after = $4 WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, c.id, c.before.other, c.before.movedAfter); err != nil {
			return fmt.Errorf("taking back a press: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET approved_macs = $3::text[]::macaddr[], pressed_address_at = $4, address_approved_at = $5, pressed_attached = $6, sent_by_itself = $7, stopped_by_itself = $8 WHERE org_id = $1 AND infrastructure_device_id = $2`,
			orgID, c.id, c.before.macs, c.before.address, c.before.approved, c.before.attached, c.before.itself, c.before.stopped); err != nil {
			return fmt.Errorf("taking back a press: %w", err)
		}
	}
	return nil
}

// freeGearName is what new gear is called: as it calls itself, or else by its address. If something else has that name, it gets
// a number.
func freeGearName(ctx context.Context, tx pgx.Tx, orgID, name, address string) (string, error) {
	names := []string{address}
	if name != "" {
		names = []string{name, fmt.Sprintf("%s (%s)", name, address), address}
	}
	for n := 2; n < 100; n++ {
		names = append(names, fmt.Sprintf("%s (%d)", address, n))
	}
	for _, n := range names {
		n, err := checkSettingName(n)
		if err != nil {
			continue
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices WHERE org_id = $1 AND name = $2)`, orgID, n).Scan(&taken); err != nil {
			return "", fmt.Errorf("looking for a name: %w", err)
		}
		if !taken {
			return n, nil
		}
	}
	return address, nil
}
