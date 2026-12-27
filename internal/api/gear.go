package api

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// maxGear is how many switches, routers and access points of one network are listed.
const maxGear = 2000

// gearTypes are the types of devices that know something about others, and what they're called here.
var gearTypes = map[string]string{
	"switch": "switch", "router": "router", "WAP": "access point", "firewall": "firewall", "broadband router": "router", "bridge": "bridge", "load balancer": "load balancer",
}

// gearKinds are the same for what a device says of itself over LLDP or CDP, with what says most first.
var gearKinds = []struct{ capability, kind string }{{"router", "router"}, {"wlan_access_point", "access point"}, {"bridge", "switch"}}

// inside is an SQL condition: an address is in a network. The second half says the same as the first, and only that finds it by an index if the
// network is a parameter. Otherwise, each network of the overview goes through all addresses that there are.
func inside(ip, network string) string {
	network += "::cidr"
	return ip + ` <<= ` + network + ` AND ` + ip + ` BETWEEN host(network(` + network + `))::inet AND host(broadcast(` + network + `))::inet`
}

// lookedFor is an SQL condition: a device that's read because of a management network, and isn't where it was. Something
// else is there, or its eye has found another engine there, and an eye sees a MAC address that isn't the device's, or it has
// been silent for a while and an eye sees its MAC address somewhere else. So it isn't in the list at its old address, and wherever it is now, it's something that nobody reads yet.
func lookedFor(d, now string) string {
	return `(` + d + `.displaced_at IS NOT NULL OR ` + d + `.by_network AND ` + d + `.out_of_service_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM infrastructure_state st WHERE st.org_id = ` + d + `.org_id AND st.infrastructure_device_id = ` + d + `.infrastructure_device_id AND st.answered_at > ` + now + `::timestamptz - interval '20 minutes')
		AND (EXISTS (SELECT 1 FROM bindings lb WHERE lb.org_id = ` + d + `.org_id AND lb.device_id = ` + d + `.device_id AND lb.closed_at IS NULL AND lb.address_space_id = ` + d + `.address_space_id AND lb.ip <> ` + d + `.address)
			AND NOT EXISTS (SELECT 1 FROM bindings lb WHERE lb.org_id = ` + d + `.org_id AND lb.device_id = ` + d + `.device_id AND lb.closed_at IS NULL AND lb.address_space_id = ` + d + `.address_space_id AND lb.ip = ` + d + `.address)
			OR ` + strangerAt(d) + `))`
}

// strangerAt is an SQL condition: the eye of a device has asked at its address since the device has last answered, and has found another
// engine, which it hasn't sent the login. And since then, an eye sees a MAC address there that isn't the device's, by what its eye was told:
// one that it only lists doesn't get the login either. The device goes on being asked, and if it comes back, it's read as before. Meanwhile, whoever is there is like something new.
func strangerAt(d string) string {
	const since = `coalesce((SELECT ls.answered_at FROM infrastructure_state ls WHERE ls.org_id = lc.org_id AND ls.infrastructure_device_id = lc.target), 'epoch')`
	notIts := func(mac string) string {
		return `CASE WHEN (SELECT ls.told_tied FROM infrastructure_snmp ls WHERE ls.org_id = lc.org_id AND ls.infrastructure_device_id = lc.target)
			THEN NOT EXISTS (SELECT 1 FROM infrastructure_snmp ls WHERE ls.org_id = lc.org_id AND ls.infrastructure_device_id = lc.target AND ` + mac + ` = ANY (ls.told_own_macs))
			ELSE NOT EXISTS (SELECT 1 FROM infrastructure_interfaces li WHERE li.org_id = lc.org_id AND li.infrastructure_device_id = lc.target AND li.mac = ` + mac + `) END`
	}
	return `EXISTS (SELECT 1 FROM collection_coverage lc WHERE lc.org_id = ` + d + `.org_id AND lc.target_kind = 'device' AND lc.target = ` + d + `.infrastructure_device_id AND lc.eye_id = ` + d + `.poller_eye_id
		AND NOT lc.last_ok AND split_part(lc.last_error, ':', 1) = 'other_device' AND lc.last_started_at > ` + since + `
		AND (EXISTS (SELECT 1 FROM interface_sightings lt WHERE lt.org_id = lc.org_id AND lt.address_space_id = ` + d + `.address_space_id AND lt.ip = ` + d + `.address AND lt.last_at > ` + since + ` AND ` + notIts("lt.mac") + `)
			OR EXISTS (SELECT 1 FROM bindings lb WHERE lb.org_id = lc.org_id AND lb.address_space_id = ` + d + `.address_space_id AND lb.ip = ` + d + `.address AND lb.closed_at IS NULL AND NOT lb.contested AND lb.device_id IS NOT NULL
				AND lb.last_observed > ` + since + ` AND lb.mac IS NOT NULL AND ` + notIts("lb.mac") + `)))`
}

// find is a device in a management network that something says is gear.
type find struct {
	*apiv1.Gear
	at []netip.Addr
	// strong says that the network itself says so, and not only its maker or a person.
	strong bool
	// mac is who has its address, if that's known, and answers are what it has said to the question for its engine.
	mac     string
	answers []engineAnswer
	// What follows from all that, for whoever tries it: where, by which eyes, the first one first, and with which login.
	// Without a login, there's nothing to try now.
	target engineAnswer
	login  string
	// wanted says that somebody has pressed for it, and pressed that nothing has come of that yet. See unused.
	wanted, pressed bool
	// For what has a record: where that says it's read, and why its login isn't sent, if it isn't, with what's to say about that.
	readAt   netip.Addr
	withheld mayuse.Reason
	saying   mayuse.About
	// despite are its excluded addresses, which somebody sees who ticks it now.
	despite []netip.Addr
	// byHand is for what an administrator has set by hand: when somebody has pressed to have it handed over to the network, or
	// zero, and which port it's read on. nil: the network looks after it. handOver says that login is tried for that.
	byHand   *byHand
	handOver bool
	// home says that a device was read here, and is looked at anew, because it isn't clear whether it's still the same.
	home bool
	// inPlaceOf is what was read at the address that this one answers at now, with another MAC address, and that nobody has found since. Nothing says that
	// it's its successor.
	inPlaceOf string
	// since is when whoever has the address was first seen there with this MAC address, and standsIn says that the inventory took them for somebody else. What's
	// older than that can be about whoever was there before.
	since    time.Time
	standsIn bool
	// goneSince is for gear that Panoptes took out of service itself, and that was read here, or has the MAC address that's here now. It
	// has to find its way back without anybody, so it's tried whatever else speaks for it, and what was tried before that doesn't count.
	goneSince time.Time
	// goneEngine is its SNMPv3 engine, or "" if it's known by its MAC address. A refusal only holds for a day, and then only this one is asked again: somebody can have entered the login on
	// it since.
	goneEngine string
	// engineOf is the device that has signed with the engine ID that answers here, if no eye sees who that is. Engine IDs
	// come along with a configuration, and nobody has signed this, so it only puts it into the list.
	engineOf *engineOwner
	// open says that it has signed at its address, and that it isn't settled which device it is. That stays so until somebody says it, or
	// it signs again and that says it. wasOpen is the same for whoever had the address then: that may be another one by now.
	open, wasOpen bool
	// other says that it's known to be something else than gear.
	other bool
	// classified says that it has been worked out what it is, as far as anybody can tell, or that it isn't in the inventory.
	classified bool
	// single says that it has answered as a printer, a battery backup or a storage box when it was read as one. Such a box can announce
	// that it's a bridge. So no login of a network goes there unless somebody presses for it.
	single bool
	// somebodyElse says that who has the address can't be what has announced it. See canHaveAnnounced.
	somebodyElse bool
	// trace is the device that's read elsewhere whose MAC address was seen here. nil: none's.
	trace *trace
	// heldUntil is set if somebody else has the address where that was seen, by the inventory. Until then, they count as still there.
	heldUntil time.Time
	// deleted is which gear that somebody has deleted this is, if nobody has pressed for it since. deletedItself are those of them that
	// something set by hand is, by its own word, and not only what's at its address now.
	deleted, deletedItself []string
	// parts are the addresses and MAC addresses of all of it, if a person has made it of two. Each address is in the list by itself.
	parts []string
}

type byHand struct {
	pressed time.Time
	port    int
	version string // v2c or v3, whichever it's read with now
	// changing says that its login is being changed, and it hasn't answered to the new one yet.
	changing bool
	login    string // the login that it's read with, or "" if it has credentials of its own
}

// trace says that an eye has seen a MAC address of a device that's read at an address that isn't its own, by its own
// word. Nothing says more surely that gear is there, and it can be that one, which has moved. But anybody can show a MAC
// address. So it's a mark and nothing more: only what a device lists itself, over a session that's signed, makes an
// address its own, and only its hardware makes something that device.
type trace struct {
	id, name, mac string
	// alive says that the device still answers at its own address, and gone that it surely isn't there any more. What's only asked now and then can be
	// neither. See surelyGone.
	alive, gone bool
	at          time.Time
	// silent says that it's read over SNMPv2c because of a management network, and has been asked in vain.
	silent bool
}

// moved reports whether that can be a device that has moved, and that only its hardware can say so: nobody signs anything over SNMPv2c.
func (t *trace) moved() bool { return t != nil && t.silent }

// surelyGone is an SQL condition: the device d of infrastructure_devices isn't where it's read any more. Something else is, or it has been asked in vain
// since its last answer. If nobody has asked it, that says nothing.
func surelyGone(d string) string {
	return `(` + d + `.displaced_at IS NOT NULL OR EXISTS (SELECT 1 FROM collection_coverage gc WHERE gc.org_id = ` + d + `.org_id AND gc.target_kind = 'device' AND gc.target = ` + d + `.infrastructure_device_id AND gc.eye_id = ` + d + `.poller_eye_id
		AND NOT gc.last_ok AND split_part(gc.last_error, ':', 1) IN ('timeout', 'other_device')
		AND gc.last_started_at > coalesce((SELECT gs.answered_at FROM infrastructure_state gs WHERE gs.org_id = ` + d + `.org_id AND gs.infrastructure_device_id = ` + d + `.infrastructure_device_id), '-infinity')))`
}

// traces are the MAC addresses of known devices that eyes have seen at addresses in a network that aren't theirs.
func (n *gearNetwork) traces(ctx context.Context, tx pgx.Tx, orgID string) (map[netip.Addr]*trace, error) {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT ON (k.ip) k.ip, k.mac::text, k.infrastructure_device_id, k.name, k.alive, k.last_at,
			EXISTS (SELECT 1 FROM infrastructure_snmp ks JOIN infrastructure_devices kd USING (org_id, infrastructure_device_id) WHERE ks.org_id = $1 AND ks.infrastructure_device_id = k.infrastructure_device_id AND (`+mayuse.VersionInUse("ks")+`) <> 'v3' AND kd.by_network AND `+inventory.AskedInVain("kd", "$4")+`),
			EXISTS (SELECT 1 FROM infrastructure_devices gd WHERE gd.org_id = $1 AND gd.infrastructure_device_id = k.infrastructure_device_id AND `+surelyGone("gd")+`) FROM (`+inventory.Traces("$2::text", "$3::cidr", "$4::timestamptz")+`) k
		ORDER BY k.ip, k.last_at DESC, k.alive, k.infrastructure_device_id COLLATE "C"`, orgID, n.space, n.cidr, n.now)
	all := map[netip.Addr]*trace{}
	var ip netip.Addr
	var t trace
	if _, err := pgx.ForEachRow(rows, []any{&ip, &t.mac, &t.id, &t.name, &t.alive, &t.at, &t.silent, &t.gone}, func() error {
		is := t
		all[ip.Unmap()] = &is
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading where the MAC addresses of gear were seen: %w", err)
	}
	return all, nil
}

// engineAnswer is what an eye got when it asked an address for its SNMPv3 engine. Nobody has signed it.
type engineAnswer struct {
	ip           netip.Addr
	eye, eyeName string
	engine       []byte
	boots        int64
	started, at  time.Time
	attached     bool // the eye's host is in its network
	reads        int  // how many devices the eye reads
}

// bothAnswer says that a person has made two devices one, and both answer.
func bothAnswer(name string) (why, help string) {
	return "somebody has said that this is " + name + ", and both answer", "if they're two after all, undo that on the page of " + name + " in the inventory"
}

// ListGear implements the service.
func (s infrastructureService) ListGear(ctx context.Context, req *connect.Request[apiv1.ListGearRequest]) (*connect.Response[apiv1.ListGearResponse], error) {
	orgID, resp := caller(ctx).orgID, &apiv1.ListGearResponse{}
	// One moment for all of it, or a device that's being added could be in it twice.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		m, err := getManagementNetwork(ctx, tx, orgID, req.Msg.GetManagementNetworkId())
		if err != nil {
			return err
		}
		resp, err = s.gearList(ctx, tx, orgID, m, &gearRound{})
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// ListAllGear implements the service.
func (s infrastructureService) ListAllGear(ctx context.Context, _ *connect.Request[apiv1.ListAllGearRequest]) (*connect.Response[apiv1.ListAllGearResponse], error) {
	orgID, resp := caller(ctx).orgID, &apiv1.ListAllGearResponse{}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		resp.Networks = nil
		all, err := listManagementNetworks(ctx, tx, orgID, "")
		if err != nil {
			return err
		}
		round := &gearRound{unnamed: true} // what's the same for all of them is only read once
		for _, m := range all {
			list, err := s.gearList(ctx, tx, orgID, m, round)
			if err != nil {
				return err
			}
			is := &apiv1.ListAllGearResponse_Network{ManagementNetworkId: m.GetManagementNetworkId(), More: list.GetMore(), Paused: len(list.GetPaused()) > 0}
			for _, g := range list.GetGear() {
				few := &apiv1.Gear{IpAddresses: g.GetIpAddresses()[:1], Marks: g.GetMarks(), State: g.GetState(), Group: g.GetGroup(), Scheduled: g.GetScheduled(), NeedsPerson: g.GetNeedsPerson(), NextTryAt: g.GetNextTryAt()}
				if g.GetKey() != "" {
					few.Key = "-"
				}
				if g.GetRecord() != nil {
					few.Record = &apiv1.Named{Id: g.GetRecord().GetId()}
				}
				is.Gear = append(is.Gear, few)
			}
			resp.Networks = append(resp.Networks, is)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// gearList is what ListGear answers.
func (s infrastructureService) gearList(ctx context.Context, tx pgx.Tx, orgID string, m *apiv1.ManagementNetwork, round *gearRound) (*apiv1.ListGearResponse, error) {
	n, err := s.loadGearNetwork(ctx, tx, orgID, m, round)
	if err != nil {
		return nil, err
	}
	list, err := s.gearIn(ctx, tx, orgID, n)
	if err != nil {
		return nil, err
	}
	if list, err = s.offerV2C(ctx, tx, orgID, n, list); err != nil {
		return nil, err
	}
	resp := &apiv1.ListGearResponse{NetworkRevision: n.revision(), CanRead: true, GoesOn: &apiv1.ListGearResponse_GoesOn{Since: m.GetReadsByItselfSince(), Eyes: m.GetEyes()}}
	for _, l := range n.logins {
		if l.v3 {
			resp.GoesOn.Logins = append(resp.GoesOn.Logins, &apiv1.Named{Id: l.id, Name: l.name})
			if l.short {
				resp.ShortLogins = append(resp.ShortLogins, &apiv1.Named{Id: l.id, Name: l.name})
			}
		}
		if l.paused(s.now()) {
			resp.Paused = append(resp.Paused, &apiv1.ListGearResponse_PausedLogin{Login: &apiv1.Named{Id: l.id, Name: l.name}, Since: timestamp(&l.pausedSince), Until: timestamp(&l.pausedUntil), RefusedBy: l.refusedBy})
		}
	}
	switch {
	case m.GetLeftAloneAt() != nil:
		resp.CanRead, resp.CannotRead = false, "this network is left alone"
	case !s.cfg.ReadsGear:
		resp.CanRead, resp.CannotRead = false, gearIsOnlyListed
	case n.readers != nil && len(n.readers) == 0:
		why, help := n.withoutReader()
		resp.Stopped, resp.CanRead, resp.CannotRead = true, false, why+". "+capitalized(help)
	case len(resp.GetGoesOn().GetLogins()) == 0 && n.sendsV2C:
		resp.CanRead, resp.CannotRead = false, "the network has no login for SNMPv3. Network gear with SNMPv2c is read by itself"
	case len(resp.GetGoesOn().GetLogins()) == 0:
		resp.CanRead, resp.CannotRead = false, "the network has no login for SNMPv3, so nothing is read there by itself. Have gear looked for there, and it's read over SNMPv2c"
	}
	if resp.SeesLittle, err = n.seesLittle(ctx, tx, orgID); err != nil {
		return nil, err
	}
	if s.cfg.ReadsGear && m.GetLeftAloneAt() == nil && (m.GetReadsByItselfSince() != nil || n.sendsV2C) {
		t := tender{infrastructureService: s, tx: tx, org: orgID, at: n.now, round: round}
		after, err := t.restoredLately(ctx)
		if err != nil {
			return nil, err
		}
		n.restored = after
		if !after && m.GetReadsByItselfSince() != nil {
			due, err := t.withoutVisitors(ctx, n, slices.Clone(list))
			if err != nil {
				return nil, err
			}
			for _, f := range due {
				f.Scheduled = f.login != ""
			}
		}
		if !after && n.sendsV2C {
			if err := s.soonWords(ctx, tx, orgID, n, list); err != nil {
				return nil, err
			}
		}
	}
	n.sayKnown(list) // last, because the others go by the state that this replaces
	for _, f := range list {
		n.notDue(f)
		f.NeedsPerson = n.needsPerson(f)
		if !resp.GetCanRead() {
			if s.cfg.ReadsGear && f.GetHandOverKey() != "" {
				f.HandOverProblem = "none of the network's logins is for SNMPv3, and only that can take it over"
			}
			f.Key, f.Ticked, f.HandOverKey = "", false, ""
		}
		resp.Gear = append(resp.Gear, f.Gear)
	}
	if err := n.listFormerMACs(ctx, tx, orgID, resp); err != nil {
		return nil, err
	}
	all := len(resp.GetGear())
	resp.Gear = atMost(maxGear, resp.GetGear())
	resp.More = uint32(all - len(resp.GetGear())) //nolint:gosec // a /16 at most
	return resp, nil
}

// listFormerMACs keeps a sighting visible if it spanned a change of master. The old MAC is
// no longer a mark of the stack. Show it only in the response, never among candidates to read.
func (n *gearNetwork) listFormerMACs(ctx context.Context, tx pgx.Tx, orgID string, resp *apiv1.ListGearResponse) error {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT ON (s.ip) host(s.ip), s.mac::text, s.last_at
		FROM interface_sightings s JOIN infrastructure_former_macs f USING (org_id, mac)
		JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE s.org_id = $1 AND s.address_space_id = $2 AND `+inside("s.ip", "$3")+`
			AND d.address_space_id = s.address_space_id AND d.by_network AND `+inventory.InService("d")+`
			AND s.first_at <= f.gone_at AND s.last_at > f.gone_at AND s.last_at > $4 AND s.last_at <= $5
			AND NOT `+inventory.Owns("d", "s.address_space_id", "s.ip", "$5")+`
			-- If it's still an interface, the ordinary traces say what to show.
			AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i JOIN infrastructure_devices o USING (org_id, infrastructure_device_id)
				WHERE i.org_id = $1 AND i.mac = s.mac AND o.out_of_service_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = s.ip AND b.closed_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = $1 AND (x.address_space_id IS NULL OR x.address_space_id = $2) AND x.cidr >>= s.ip)
			AND NOT EXISTS (SELECT 1 FROM gear_deleted($1, $2, s.ip, s.mac, NULL, '{}', '{}', d.infrastructure_device_id))
		ORDER BY s.ip, s.last_at DESC, s.mac`, orgID, n.space, n.cidr, n.now.Add(-inventory.TraceKept), n.now)
	var ip, mac string
	var seen time.Time
	var listed map[string]bool
	_, err := pgx.ForEachRow(rows, []any{&ip, &mac, &seen}, func() error {
		if listed == nil {
			listed = map[string]bool{}
			for _, g := range resp.GetGear() {
				for _, at := range g.GetIpAddresses() {
					listed[at] = true
				}
			}
		}
		if !listed[ip] {
			resp.Gear = append(resp.Gear, &apiv1.Gear{
				IpAddresses: []string{ip}, Mac: mac, LastSeenAt: timestamp(&seen),
				State: apiv1.GearState_GEAR_STATE_LEFT_ALONE, Group: apiv1.GearGroup_GEAR_GROUP_NOT_NOW, NeedsPerson: true,
				Why: "this MAC address is still seen here after a device stopped listing it. Its current owner is unknown",
			})
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("listing former MAC addresses still seen elsewhere: %w", err)
	}
	return nil
}

// atMost cuts a list that's too long, and keeps its order. What's only there because it's in the network goes first: it must
// not push out what somebody can do something about.
func atMost(most int, list []*apiv1.Gear) []*apiv1.Gear {
	if len(list) <= most {
		return list
	}
	place := map[*apiv1.Gear]int{}
	for i, g := range list {
		place[g] = i
	}
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(a, b *apiv1.Gear) int { return cmp.Compare(onlyThere(a), onlyThere(b)) })
	list = list[:most]
	slices.SortFunc(list, func(a, b *apiv1.Gear) int { return cmp.Compare(place[a], place[b]) })
	return list
}

// onlyThere is 1 for what's only listed because it's in the network, and 0 for the rest.
func onlyThere(g *apiv1.Gear) int {
	if len(g.GetMarks()) == 1 && g.GetMarks()[0] == apiv1.GearMark_GEAR_MARK_IN_NETWORK {
		return 1
	}
	return 0
}

// gearIn finds the gear in a management network, by address.
func (s infrastructureService) gearIn(ctx context.Context, tx pgx.Tx, orgID string, n *gearNetwork) ([]*find, error) {
	m, round := n.ManagementNetwork, n.round
	cidr, err := netip.ParsePrefix(m.GetSettings().GetCidr())
	if err != nil {
		return nil, fmt.Errorf("reading a management network: %w", err)
	}
	space := m.GetSettings().GetAddressSpaceId()
	finds := map[string]*find{} // by device, or by address if that isn't in the inventory
	byAddress := map[netip.Addr]*find{}
	add := func(key string, ip netip.Addr) *find {
		f := finds[key]
		if f == nil {
			f = &find{Gear: &apiv1.Gear{}}
			finds[key] = f
		}
		if !slices.Contains(f.at, ip) {
			f.at = append(f.at, ip)
		}
		byAddress[ip] = f
		return f
	}

	gone, err := round.goneIn(ctx, s, tx, orgID)
	if err != nil {
		return nil, err
	}
	var makesRoom []string
	for _, g := range gone {
		if !g.stranger {
			makesRoom = append(makesRoom, g.id)
		}
	}

	// What's read, or was.
	rows, _ := tx.Query(ctx, `SELECT d.infrastructure_device_id, d.name, d.address, coalesce(d.device_id, ''), d.out_of_service_at IS NOT NULL, coalesce((SELECT s.withheld FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), ''),
			NOT d.by_network AND d.poller_eye_id IS NOT NULL, coalesce(d.hand_over_at, 'epoch'), coalesce((SELECT s.port FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), 0),
			coalesce((SELECT `+mayuse.VersionInUse("s")+` FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), ''),
			EXISTS (SELECT 1 FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id AND s.login_change_id IS NOT NULL),
			coalesce((SELECT s.login_id FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), ''),
			ARRAY(SELECT m::text FROM infrastructure_snmp s, unnest(s.approved_macs) m WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), coalesce(`+mayuse.CurrentMAC("d.org_id", "d.address_space_id", "d.address")+`::text, '')
		FROM infrastructure_devices d LEFT JOIN infrastructure_snmp n USING (org_id, infrastructure_device_id) WHERE d.org_id = $1 AND d.same_as IS NULL AND NOT `+lookedFor("d", "$4")+` AND d.address_space_id = $2 AND `+inside("d.address", "$3")+`
			-- What Panoptes took out of service itself makes room for whoever answers there, if its network looks who that is. Over SNMPv2c, a
			-- person would make a second record of it by a press, so they see the old one.
			AND NOT (d.infrastructure_device_id = ANY ($6) AND CASE WHEN n.version = 'v3' THEN `+answeredSince+` ELSE $5 END)
		ORDER BY d.out_of_service_at NULLS FIRST`, orgID, space, cidr, s.now(), round.tending, append([]string{}, makesRoom...))
	var id, name, device string
	var ip netip.Addr
	var out, manual bool
	var withheld mayuse.Reason
	var hand byHand
	var approved []string
	var current string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &ip, &device, &out, &withheld, &manual, &hand.pressed, &hand.port, &hand.version, &hand.changing, &hand.login, &approved, &current}, func() error {
		ip = ip.Unmap()
		if out && byAddress[ip] != nil {
			return nil // another one is there now
		}
		f := add(or(device, ip.String()), ip)
		f.Record, f.Name, f.State = &apiv1.Named{Id: id, Name: name}, name, apiv1.GearState_GEAR_STATE_READ
		f.readAt, f.withheld = ip, withheld
		f.saying = mayuse.About{Record: true, V2C: hand.version == "v2c", Approved: approved, Current: current}
		if manual {
			is := hand
			f.byHand = &is
		}
		if out {
			f.State = apiv1.GearState_GEAR_STATE_OUT_OF_SERVICE
		}
		if device != "" {
			f.Device = &apiv1.Named{Id: device, Name: name}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading which gear is known: %w", err)
	}

	traces, err := n.traces(ctx, tx, orgID)
	if err != nil {
		return nil, err
	}
	// Which of those that have an address here are read, and where. It's a query of its own: with all of it in one, the
	// database takes minutes for a few hundred devices.
	type recordAt struct {
		id, name         string
		away, own, alive bool
		gone             bool // surely, see surelyGone
		v2c              bool
		port             bool // the MAC address there is one of its own, as it has said itself
		readHere         bool // it's its address, whoever is there now
	}
	records := map[netip.Addr]recordAt{}
	rows, _ = tx.Query(ctx, `SELECT b.ip, x.infrastructure_device_id, x.name, `+lookedFor("x", "$4")+` AS away, `+inventory.Owns("x", "b.address_space_id", "b.ip", "$4")+`, `+inventory.AnswersNow("x", "$4")+`, `+surelyGone("x")+`,
			EXISTS (SELECT 1 FROM infrastructure_snmp xs WHERE xs.org_id = $1 AND xs.infrastructure_device_id = x.infrastructure_device_id AND (`+mayuse.VersionInUse("xs")+`) <> 'v3'),
			EXISTS (SELECT 1 FROM infrastructure_interfaces xi WHERE xi.org_id = $1 AND xi.infrastructure_device_id = x.infrastructure_device_id AND xi.mac = b.mac)
				OR EXISTS (SELECT 1 FROM infrastructure_hardware xh WHERE xh.org_id = $1 AND xh.infrastructure_device_id = x.infrastructure_device_id AND b.mac = ANY (xh.port_macs)),
			x.address_space_id = b.address_space_id AND x.address = b.ip
		FROM infrastructure_devices x JOIN bindings b ON b.org_id = x.org_id AND b.device_id = x.device_id AND b.closed_at IS NULL
		WHERE x.org_id = $1 AND x.out_of_service_at IS NULL AND b.address_space_id = $2 AND `+inside("b.ip", "$3")+` ORDER BY b.ip, away DESC, x.infrastructure_device_id COLLATE "C"`, orgID, space, cidr, s.now())
	var at recordAt
	if _, err := pgx.ForEachRow(rows, []any{&ip, &at.id, &at.name, &at.away, &at.own, &at.alive, &at.gone, &at.v2c, &at.port, &at.readHere}, func() error { records[ip.Unmap()] = at; return nil }); err != nil {
		return nil, fmt.Errorf("reading which gear has an address here: %w", err)
	}

	joined, err := joinedByPeople(ctx, tx, orgID)
	if err != nil {
		return nil, err
	}
	// Of which type everything is that has an address here, by device. This is one more query of its own, for the same reason.
	type typed struct {
		typ    string
		chosen bool
	}
	types := map[string]typed{}
	rows, _ = tx.Query(ctx, `SELECT t.device_id, coalesce(t.type, ''), coalesce(t.chosen, false) FROM device_types_now t
		WHERE t.org_id = $1 AND t.device_id = ANY (ARRAY(SELECT b.device_id FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND `+inside("b.ip", "$3")+` AND b.closed_at IS NULL AND b.device_id IS NOT NULL))`, orgID, space, cidr)
	var kindOf typed
	if _, err := pgx.ForEachRow(rows, []any{&device, &kindOf.typ, &kindOf.chosen}, func() error { types[device] = kindOf; return nil }); err != nil {
		return nil, fmt.Errorf("reading of which type gear is: %w", err)
	}

	// What the inventory says about who is there.
	called := calledName
	if n.round.unnamed {
		called = "''"
	}
	rows, _ = tx.Query(ctx, `SELECT b.ip, d.device_id, coalesce(`+called+`, ''), coalesce(b.mac::text, ''), b.last_observed, dt.device_id IS NOT NULL, dt.network_type, d.randomized, d.first_seen, b.opened_at,
			-- Whoever is at the address of a switch after a gap counts as the switch for a while, whatever MAC address that is. See identity.State.atHome.
			-- Since when it has been seen there, if it isn't one of the switch's.
			(SELECT coalesce((SELECT min(g.seen_at) FROM sightings g WHERE g.org_id = $1 AND g.address_space_id = b.address_space_id AND g.ip = b.ip AND g.mac = b.mac), b.last_observed)
				WHERE (b.mac IS NULL AND d.claim_broken) OR (b.mac IS NOT NULL
					AND (d.kind = 'infrastructure' OR d.kind = 'mac' AND EXISTS (SELECT 1 FROM device_macs own WHERE own.org_id = $1 AND own.device_id = b.device_id))
					AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.mac = b.mac AND m.device_id = b.device_id AND `+gearMACOwner("b.address_space_id")+`)))
		FROM bindings b JOIN devices d USING (org_id, device_id) LEFT JOIN device_types dt ON dt.org_id = d.org_id AND dt.device_id = d.device_id
		WHERE b.org_id = $1 AND b.address_space_id = $2 AND `+inside("b.ip", "$3")+` AND b.closed_at IS NULL ORDER BY b.ip`, orgID, space, cidr)
	type there struct {
		device, name, mac, maker string
		registered               string // whom the MAC address is registered to, also if they don't make gear
		other                    bool   // it's known to be something else than gear
		classified               bool
		seen, first              time.Time
		since                    time.Time // when it was first seen there
		standsIn                 bool      // it was taken for another device, only because of the address
	}
	who := map[netip.Addr]there{}
	instead, kindBefore, lost := map[netip.Addr]string{}, map[netip.Addr]string{}, map[netip.Addr]string{} // whom somebody else is taken for, what that one was, and its name if nobody knows where it is
	parts, partOf := map[string][]string{}, map[netip.Addr]string{}                                        // of what people have made one, and where it is
	// partAt is what an address goes by in the list that isn't in there yet.
	partAt := func(ip netip.Addr) string {
		if w := who[ip]; w.device != "" && !joined[w.device] {
			return w.device
		}
		return ip.String()
	}
	var mac string
	var netType *string
	var seen, first, opened time.Time
	var hasType, randomized bool
	var since *time.Time
	type pendingNetCheck struct {
		ip         netip.Addr
		device     string
		recordID   string
		recordName string
	}
	var recheck []pendingNetCheck
	if _, err := pgx.ForEachRow(rows, []any{&ip, &device, &name, &mac, &seen, &hasType, &netType, &randomized, &first, &opened, &since}, func() error {
		ip = ip.Unmap()
		if joined[device] {
			partOf[ip], parts[device] = device, append(parts[device], ip.String(), mac)
		}
		r, typ, chosen := records[ip], types[device].typ, types[device].chosen
		id, record := r.id, r.name
		if _, err := netip.ParseAddr(name); err == nil || name == mac {
			name = "" // it has none, so it goes by that. It may say one itself, see below
		}
		maker := gearMaker(mac)
		if r.away && r.v2c {
			id = "" // nobody can prove over SNMPv2c that it's that one, so it's read here as something new, and its hardware says it then
		}
		if id != "" && !r.own && joined[device] && !r.port {
			id = "" // a person has said that it's that one, and nothing else does
		}
		standsIn := since != nil && !r.port // it can list one that the inventory doesn't have yet
		if standsIn && !r.own {
			id = "" // it's only taken for that one, and has none of its MAC addresses
		}
		if id != "" && !r.own {
			// It has the MAC address of a device that's read elsewhere, and that one doesn't say that it's here.
			if t := traces[ip]; t == nil || t.at.Before(seen) {
				traces[ip] = &trace{id: id, name: record, mac: mac, alive: r.alive, gone: r.gone, at: seen}
			}
			return nil
		}
		if r.away {
			id = "" // it's nowhere at the moment, so it can be read here as something new
		}
		if t := traces[ip]; t != nil && t.mac != mac && t.at.Add(time.Hour).Before(seen) {
			delete(traces, ip) // whoever has been seen there since is somebody else. It's known to the hour
		}
		if standsIn && id == "" {
			// What's known of that device says nothing about who is there now, unless that's surely its successor. See succeeds.
			if instead[ip] = device; netType != nil && gearTypes[*netType] != "" {
				kindBefore[ip] = gearTypes[*netType]
			}
			if r.readHere && r.away {
				lost[ip] = r.name
			}
			device, name, typ, netType, hasType, first = "", "", "", nil, false, *since
		} else {
			since = nil
		}
		var netKind string
		if joined[device] {
			// What's known about the device can be about another part of it.
		} else if netType != nil {
			netKind = gearTypes[*netType]
		} else if hasType {
			// Pre-upgrade row with no stored network_type yet: recompute without user names/facts after closing rows.
			recheck = append(recheck, pendingNetCheck{ip: ip, device: device, recordID: id, recordName: record})
		}
		kind := or(gearTypes[typ], netKind)
		// Whatever has nothing but SNMPv2c is silent until it's asked with the right community string. So if the network has
		// a login for that, everything there is listed that isn't known to be something else.
		// Many makers of gear make printers, phones and cameras too, so what's known to be one of those isn't listed for its maker.
		other := kind == "" && typ != ""
		who[ip] = there{device, name, mac, maker, registeredTo(mac), other, hasType, seen, first, opened, false}
		if since != nil {
			who[ip] = there{device, name, mac, maker, registeredTo(mac), other, hasType, seen, first, *since, true}
		}
		key := device
		if device == "" || joined[device] && id == "" {
			key = ip.String() // what speaks for one of its addresses says nothing about the others
		}
		alone := byAddress[ip] == nil && finds[key] == nil // nothing else speaks for it
		only := kind == "" && maker == "" && alone
		if other && alone && (id == "" || only) || only && (randomized || !n.hasV2C()) { // gear doesn't make up its MAC addresses, phones do
			return nil
		}
		f := byAddress[ip]
		if f == nil {
			f = add(key, ip)
		}
		if id != "" && f.Record == nil { // it's read at an address somewhere else
			f.Record, f.Name, f.State = &apiv1.Named{Id: id, Name: record}, record, apiv1.GearState_GEAR_STATE_READ
		}
		if kind != "" {
			f.Kind = kind
			if netKind != "" {
				f.marked(apiv1.GearMark_GEAR_MARK_CLASSIFIED)
			}
			if (chosen || joined[device]) && gearTypes[typ] != "" {
				f.marked(apiv1.GearMark_GEAR_MARK_CHOSEN)
			}
		}
		if maker != "" {
			f.marked(apiv1.GearMark_GEAR_MARK_MAC_MAKER)
		}
		if only {
			f.marked(apiv1.GearMark_GEAR_MARK_IN_NETWORK)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("looking for gear in the inventory: %w", err)
	}
	// Something can be said about a MAC address of it that's nowhere to be seen now.
	rows, _ = tx.Query(ctx, `SELECT device_id, mac::text FROM device_macs WHERE org_id = $1 AND device_id = ANY ($2)`, orgID, slices.Collect(maps.Keys(parts)))
	if _, err := pgx.ForEachRow(rows, []any{&device, &mac}, func() error { parts[device] = append(parts[device], mac); return nil }); err != nil {
		return nil, fmt.Errorf("reading what people have made one: %w", err)
	}
	checked := map[string]string{}
	for _, p := range recheck {
		nt, ok := checked[p.device]
		if !ok {
			var err error
			nt, err = devices.NetworkType(ctx, tx, identity.OrgID(orgID), identity.DeviceID(p.device), s.now())
			if err != nil {
				return nil, fmt.Errorf("checking network classification for %s: %w", p.device, err)
			}
			checked[p.device] = nt
		}
		if netKind := gearTypes[nt]; netKind != "" {
			f := byAddress[p.ip]
			if f == nil {
				f = add(p.device, p.ip)
			}
			if p.recordID != "" && f.Record == nil {
				f.Record, f.Name, f.State = &apiv1.Named{Id: p.recordID, Name: p.recordName}, p.recordName, apiv1.GearState_GEAR_STATE_READ
			}
			f.Kind = or(f.GetKind(), netKind)
			f.marked(apiv1.GearMark_GEAR_MARK_CLASSIFIED)
		}
	}

	// Where the MAC address of a device was seen that's read elsewhere.
	for at, t := range traces {
		if f := byAddress[at]; f != nil && f.Record != nil {
			continue // something is read there
		} else if f == nil {
			f = add(at.String(), at)
			f.trace, f.mac, f.Mac, f.LastSeenAt = t, t.mac, t.mac, timestamp(&t.at)
		} else {
			f.trace = t
		}
	}

	// What says so itself, to a switch that's read or to an eye.
	if !round.hasHeard {
		if round.heard, _, err = s.suggestions(ctx, tx, orgID); err != nil {
			return nil, err
		}
		round.hasHeard = true
	}
	byMAC := map[string]netip.Addr{}
	for ip, w := range who {
		if w.mac != "" {
			if was, ok := byMAC[w.mac]; !ok || ip.Less(was) {
				byMAC[w.mac] = ip
			}
		}
	}
	announced := make([]string, 0, len(round.heard))
	for _, h := range round.heard {
		if h.GetMac() != "" {
			announced = append(announced, h.GetMac())
		}
	}
	whose, err := devicesOf(ctx, tx, orgID, space, announced)
	if err != nil {
		return nil, err
	}
	agrees := map[*find]bool{} // one announcement that fits is enough
	for _, h := range round.heard {
		in := h.GetSettings().GetAddressSpaceId()
		at, err := netip.ParseAddr(h.GetSettings().GetAddress())
		if err != nil { // many don't say where they're managed, and an eye sees their MAC address somewhere
			if ip, ok := byMAC[h.GetMac()]; ok && h.GetMac() != "" {
				at, err, in = ip, nil, space
			}
		}
		if err != nil || in != space || !cidr.Contains(at) || who[at].standsIn && h.GetLastSeen().AsTime().Before(who[at].since) {
			continue // it hasn't said where it's managed, or it isn't clear in which address space that is, or that was somebody else
		}
		f := byAddress[at]
		if f == nil {
			f = add(partAt(at), at)
		}
		f.Name = or(f.GetName(), h.GetName())
		f.Mac = or(f.GetMac(), h.GetMac())
		for _, k := range gearKinds {
			if f.GetKind() == "" && slices.Contains(h.GetCapabilities(), k.capability) {
				f.Kind = k.kind
			}
		}
		if w := who[at]; w.mac != "" {
			// By its MAC address, it's known who has announced that. Otherwise it's only a guess, and none about somebody who came later.
			agrees[f] = agrees[f] || h.GetMac() == w.mac || w.device != "" && whose[h.GetMac()] == w.device || canHaveAnnounced(h.GetMac(), w.mac) && !h.GetLastSeen().AsTime().Before(w.since)
			f.somebodyElse = !agrees[f]
		}
		f.LastSeenAt = h.GetLastSeen()
		for _, by := range h.GetHeard() {
			f.marked(gearMarks[by.GetProtocol()])
		}
	}

	// Exclude devices or addresses explicitly approved as single-device SNMP targets.
	singleDevices := map[string]bool{}
	singleIPs := map[netip.Addr]bool{}
	sRows, err := tx.Query(ctx, `
		SELECT sa.device_id, sa.ip FROM single_approvals sa
		WHERE sa.org_id = $1 AND sa.address_space_id = $2
		UNION ALL
		SELECT a.old_device_id, sa.ip FROM single_approvals sa
		JOIN device_aliases a ON a.org_id = sa.org_id AND a.new_device_id = sa.device_id
		WHERE sa.org_id = $1 AND sa.address_space_id = $2`, orgID, space)
	if err != nil {
		return nil, fmt.Errorf("checking single-device SNMP approvals for gear: %w", err)
	}
	var sDev string
	var sIP netip.Addr
	if _, err := pgx.ForEachRow(sRows, []any{&sDev, &sIP}, func() error {
		singleDevices[sDev] = true
		singleIPs[sIP.Unmap()] = true
		return nil
	}); err != nil {
		return nil, fmt.Errorf("checking single-device SNMP approvals for gear: %w", err)
	}

	// What has answered as one of those stays one, whether anybody still reads it or not.
	singleKinds := map[string]bool{}
	rows, _ = tx.Query(ctx, `SELECT device_id FROM single_kinds WHERE org_id = $1
		UNION SELECT a.new_device_id FROM single_kinds k JOIN device_aliases a ON a.org_id = k.org_id AND a.old_device_id = k.device_id WHERE k.org_id = $1`, orgID)
	if _, err := pgx.ForEachRow(rows, []any{&sDev}, func() error { singleKinds[sDev] = true; return nil }); err != nil {
		return nil, fmt.Errorf("reading what has answered as a single device: %w", err)
	}

	// Who answers over SNMPv3, and what's an address of something that's read already, by its own word.
	answers, err := n.answers(ctx, tx, orgID)
	if err != nil {
		return nil, err
	}
	for ip, w := range who {
		if list := slices.DeleteFunc(slices.Clone(answers[ip]), func(a engineAnswer) bool { return w.standsIn && a.at.Before(w.since) }); len(list) > 0 {
			answers[ip] = list
		} else {
			delete(answers, ip) // the one before has said that
		}
	}
	reads := map[netip.Addr]*apiv1.Named{}
	rows, _ = tx.Query(ctx, `SELECT DISTINCT ON (a.ip) a.ip, d.infrastructure_device_id, d.name FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE a.org_id = $1 AND a.address_space_id = $2 AND `+inside("a.ip", "$3")+` AND d.poller_eye_id IS NOT NULL AND NOT (a.ip = d.address AND `+lookedFor("d", "$4")+`) AND d.displaced_at IS NULL ORDER BY a.ip, d.created_at`, orgID, space, cidr, s.now())
	if _, err := pgx.ForEachRow(rows, []any{&ip, &id, &name}, func() error { reads[ip.Unmap()] = &apiv1.Named{Id: id, Name: name}; return nil }); err != nil {
		return nil, fmt.Errorf("reading which addresses gear says are its own: %w", err)
	}
	// It's one device with all of its addresses, whether the inventory knows them already or not.
	for ip, is := range reads {
		if byAddress[ip] != nil {
			continue
		}
		for _, f := range finds {
			if f.GetRecord().GetId() == is.GetId() && f.withheld != mayuse.Yes && f.byHand == nil {
				f.at, byAddress[ip] = append(f.at, ip), f
			}
		}
	}
	engines, err := round.enginesIn(ctx, tx, orgID, s.now())
	if err != nil {
		return nil, err
	}
	n.engines = engines
	elsewhere := map[string]netip.Addr{} // where the engine of something answers that doesn't answer where it's read
	for ip, list := range answers {
		f := byAddress[ip]
		if o, ok := engines[string(list[0].engine)]; ok && who[ip].mac == "" && reads[ip] == nil && (f == nil || f.Record == nil && f.trace == nil) && (o.space != space || o.at != ip) && !list[0].at.Before(o.since) {
			if f == nil {
				f = add(partAt(ip), ip)
			}
			f.engineOf = &o
			if !o.alive {
				elsewhere[o.id] = ip
			}
		}
		maker := engineMaker(list[0].engine)
		if f == nil && (maker != "" || (n.wasOpen(ip) || n.isOpen(ip, who[ip].mac, list)) && !who[ip].other) && reads[ip] == nil {
			f = add(partAt(ip), ip)
		}
		if f == nil {
			continue
		}
		f.answers = append(f.answers, list...)
		if maker != "" {
			f.marked(apiv1.GearMark_GEAR_MARK_ENGINE_MAKER)
			f.Maker = or(f.GetMaker(), maker)
		}
	}
	if err := succeeds(ctx, tx, orgID, space, instead, func(ip netip.Addr, macs []string) {
		f, w := byAddress[ip], who[ip]
		if kind := kindBefore[ip]; f != nil && kind != "" && len(answers[ip]) > 0 && sameMaker(w.mac, macs, answers[ip][0].engine) {
			f.Kind = or(f.GetKind(), kind)
			f.marked(apiv1.GearMark_GEAR_MARK_CLASSIFIED)
		} else if lost[ip] != "" && len(answers[ip]) > 0 {
			if f == nil {
				f = add(ip.String(), ip)
				f.answers = append(f.answers, answers[ip]...)
			}
			f.inPlaceOf = lost[ip]
		}
	}); err != nil {
		return nil, err
	}
	rows, _ = tx.Query(ctx, `SELECT d.address, (SELECT h.engine_id FROM infrastructure_hardware h WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1),
			-- That it was there before says nothing: whoever has the address by now is somebody else.
			EXISTS (SELECT 1 FROM interface_sightings t JOIN infrastructure_interfaces i ON i.org_id = t.org_id AND i.mac = t.mac WHERE t.org_id = d.org_id AND t.address_space_id = d.address_space_id AND t.ip = d.address
				AND i.infrastructure_device_id = d.infrastructure_device_id AND t.last_at >= d.displaced_at)
			AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND b.mac IS NOT NULL
				AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = d.org_id AND i.infrastructure_device_id = d.infrastructure_device_id AND i.mac = b.mac))
		FROM infrastructure_devices d WHERE d.org_id = $1 AND d.address_space_id = $2 AND `+inside("d.address", "$3")+` AND d.by_network AND d.displaced_at IS NOT NULL AND d.other_at IS NULL AND d.out_of_service_at IS NULL`, orgID, space, cidr)
	var lastEngine []byte
	var ownSeen bool
	if _, err := pgx.ForEachRow(rows, []any{&ip, &lastEngine, &ownSeen}, func() error {
		ip = ip.Unmap()
		f := byAddress[ip]
		if f == nil && len(answers[ip]) > 0 {
			f = add(partAt(ip), ip)
			f.answers = append(f.answers, answers[ip]...)
		}
		if f != nil {
			// Whoever has the address now isn't it because of that. The one that has signed there is, and its own MAC address says so too.
			f.home = f.Record == nil && (ownSeen || lastEngine != nil && !ofAnAddress(lastEngine) && slices.ContainsFunc(f.answers, func(a engineAnswer) bool { return a.ip == ip && bytes.Equal(a.engine, lastEngine) }))
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what's looked at anew: %w", err)
	}
	// Whoever answers at an address isn't what went out of service because of that. It has to be its engine, and nobody's else. At its old address,
	// an ID that's made from that one is whoever's who has it now, so there it takes one of its MAC addresses too.
	itsEngine := func(g goneGear, ip netip.Addr, here bool) bool {
		if slices.ContainsFunc(answers[ip], func(a engineAnswer) bool { return a.at.After(g.since) && string(a.engine) != g.engine }) {
			return false
		}
		return !here || !ofAnAddress([]byte(g.engine)) || slices.Contains(g.macs, who[ip].mac)
	}
	for _, g := range gone {
		home := g.space == space && cidr.Contains(g.at)
		if g.engine != "" { // over SNMPv3, at its old address, or wherever its engine answers
			for ip, list := range answers {
				f := byAddress[ip]
				here := home && ip == g.at
				if here && g.stranger || !list[0].at.After(g.since) || !here && (string(list[0].engine) != g.engine || who[ip].other || reads[ip] != nil) || f != nil && f.Record != nil {
					continue
				}
				if f == nil {
					f = add(partAt(ip), ip)
					f.answers = append(f.answers, list...)
				}
				if !itsEngine(g, ip, here) {
					continue // it's in the list, and something else has to say that it's gear
				}
				if f.goneEngine != "" && f.goneEngine == string(list[0].engine) {
					continue // two were read there, and it's the other one
				}
				f.answers = slices.DeleteFunc(f.answers, func(a engineAnswer) bool { return !a.at.After(g.since) })
				f.goneSince, f.goneEngine = g.since, g.engine
			}
			continue
		}
		if !home {
			continue
		}
		for ip, w := range who {
			if f := byAddress[ip]; f != nil && f.Record == nil && slices.Contains(g.macs, w.mac) && w.seen.After(g.since) {
				f.goneSince = g.since
			}
		}
	}
	for _, f := range finds {
		if ip, ok := elsewhere[f.GetRecord().GetId()]; ok && f.readAt.IsValid() && f.byHand == nil && f.GetState() == apiv1.GearState_GEAR_STATE_READ {
			f.Why, f.Help = "it doesn't answer, and something answers with its SNMPv3 engine ID at "+ip.String()+". It can have moved there", "if it has, have that one read"
		}
	}
	// The part of a split stack that answers at its address, while the other parts are looked for.
	rows, _ = tx.Query(ctx, `SELECT split_into, name FROM infrastructure_devices WHERE org_id = $1 AND split_into IS NOT NULL AND displaced_at IS NOT NULL`, orgID)
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		for _, f := range finds {
			if f.GetRecord().GetId() == id {
				f.Why = "it's a part of " + name + ", whose other parts are being looked for"
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading which stacks have split: %w", err)
	}
	for ip, is := range reads {
		if f := byAddress[ip]; f != nil && f.Record == nil {
			f.Record, f.Name, f.State = is, is.GetName(), apiv1.GearState_GEAR_STATE_READ
		}
	}

	// What a person has made one with a device that's read, and what answers there all the same. If the device says itself
	// that it has that address, it's just that.
	rows, _ = tx.Query(ctx, `SELECT p.address, k.infrastructure_device_id, k.name FROM infrastructure_devices p JOIN infrastructure_devices k ON k.org_id = p.org_id AND k.infrastructure_device_id = p.same_as
		WHERE p.org_id = $1 AND p.address_space_id = $2 AND `+inside("p.address", "$3")+` AND p.address <> k.address AND k.poller_eye_id IS NOT NULL AND `+inventory.InService("k")+`
			AND EXISTS (SELECT 1 FROM engine_answers a WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = p.address AND a.answered_at > p.out_of_service_at AND a.answered_at > $4)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_addresses a WHERE a.org_id = $1 AND a.infrastructure_device_id = k.infrastructure_device_id AND a.address_space_id = $2 AND a.ip = p.address)`, orgID, space, cidr, s.now().Add(-answersCount))
	if _, err := pgx.ForEachRow(rows, []any{&ip, &id, &name}, func() error {
		f := byAddress[ip.Unmap()]
		if f == nil {
			f = add(ip.Unmap().String(), ip.Unmap())
		}
		if f.Record != nil && f.GetRecord().GetId() != id {
			return nil // it's read as something else by now
		}
		k := &apiv1.Named{Id: id, Name: name}
		f.Record, f.LooksLike, f.BothAnswer, f.State = k, k, true, apiv1.GearState_GEAR_STATE_READ
		f.Why, f.Help = bothAnswer(name)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what somebody has made one: %w", err)
	}

	list := make([]*find, 0, len(finds))
	for _, f := range finds {
		slices.SortFunc(f.at, netip.Addr.Compare)
		conflict := false
		for _, at := range f.at {
			if singleIPs[at] {
				conflict = true
			}
			f.IpAddresses = append(f.IpAddresses, at.String())
			w := who[at]
			f.parts = append(f.parts, parts[partOf[at]]...)
			f.Name, f.Mac, f.mac = or(f.GetName(), w.name), or(f.GetMac(), w.mac), or(f.mac, w.mac)
			f.Maker = or(or(w.maker, f.GetMaker()), w.registered)
			if f.standsIn = f.standsIn || w.standsIn; w.since.After(f.since) {
				f.since = w.since
			}
			if f.FirstSeenAt == nil && !w.first.IsZero() {
				f.FirstSeenAt = timestamp(&w.first)
			}
			f.other = f.other || w.other
			f.single = f.single || singleKinds[w.device]
			f.classified = f.classified || w.classified || w.device == "" && !w.standsIn
			if w.device != "" && f.Device == nil {
				f.Device = &apiv1.Named{Id: w.device, Name: w.name}
			}
			if !w.seen.IsZero() && w.seen.After(f.GetLastSeenAt().AsTime()) {
				f.LastSeenAt = timestamp(&w.seen)
			}
		}
		if conflict || f.Device != nil && singleDevices[f.Device.GetId()] {
			continue
		}
		list = append(list, f)
	}
	slices.SortFunc(list, func(a, b *find) int {
		return cmp.Or(a.at[0].Compare(b.at[0]), strings.Compare(a.GetName(), b.GetName()))
	})
	for _, f := range list {
		for _, at := range f.at {
			// Whoever answers there can be either of them. That's known to the hour, see above.
			if w := who[at]; f.trace != nil && traces[at] == f.trace && w.mac != "" && w.mac != f.trace.mac && (records[at].id != f.trace.id || w.standsIn) {
				f.heldUntil = w.seen.Add(time.Hour)
			}
		}
		f.strong = f.saysItsGear() && (!f.somebodyElse || onlyGear(f.mac)) || f.has(apiv1.GearMark_GEAR_MARK_CLASSIFIED) || f.trace != nil || f.home || !f.goneSince.IsZero()
		f.open = f.Record == nil && !f.other && slices.ContainsFunc(f.at, func(ip netip.Addr) bool { return n.isOpen(ip, who[ip].mac, answers[ip]) })
		f.wasOpen = f.Record == nil && slices.ContainsFunc(f.at, n.wasOpen)
		f.strong = (f.strong || f.open) && !f.single
	}
	if err := s.judgeGear(ctx, tx, orgID, n, list); err != nil {
		return nil, err
	}
	return list, nil
}

// answeredSince is an SQL condition: something has answered the opening question of SNMPv3 at the address of the device d since it went
// out of service.
const answeredSince = `EXISTS (SELECT 1 FROM engine_answers fa WHERE fa.org_id = d.org_id AND fa.address_space_id = d.address_space_id AND fa.ip = d.address AND fa.answered_at > d.out_of_service_at)`

// goneGear is gear that Panoptes took out of service itself, and that its network looks for: over SNMPv3 by its engine, and otherwise by its MAC
// addresses. If it's back with another engine, it's looked at like anything else, once the network says that it's gear.
type goneGear struct {
	id, space string
	at        netip.Addr
	since     time.Time
	engine    string
	macs      []string
	// stranger says that its address is surely something else's by now. Nobody gets a login there because of it.
	stranger bool
}

// goneFrom returns all of an organization that a network looks for. That goes through everything that's out of service, so a round reads it before it
// locks the settings. See gearRound.
func (s infrastructureService) goneFrom(ctx context.Context, q db.Querier, org string) ([]goneGear, error) {
	looks, err := s.lookedForByNetworks(ctx, q, org, nil)
	if err != nil || len(looks) == 0 {
		return nil, err
	}
	rows, _ := q.Query(ctx, `SELECT d.infrastructure_device_id, d.address_space_id, d.address, d.out_of_service_at, CASE WHEN s.version = 'v3' THEN `+mayuse.LastEngine+` END,
			ARRAY(SELECT DISTINCT m::text FROM unnest(s.approved_macs || CASE WHEN s.version = 'v3' THEN s.own_macs ELSE '{}' END || (
				SELECT h.port_macs FROM infrastructure_hardware h WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1)) m), `+mayuse.StrangerAt("d")+`
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) AND d.retired_after IS NOT NULL AND d.same_as IS NULL
		ORDER BY d.out_of_service_at, d.infrastructure_device_id COLLATE "C"`, org, looks)
	gone, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (g goneGear, err error) {
		var engine []byte
		err = row.Scan(&g.id, &g.space, &g.at, &g.since, &engine, &g.macs, &g.stranger)
		g.at, g.engine = g.at.Unmap(), string(engine)
		return g, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading what could come back: %w", err)
	}
	return gone, nil
}

// goneIn is goneFrom once in a round.
func (e *gearRound) goneIn(ctx context.Context, s infrastructureService, q db.Querier, org string) (_ []goneGear, err error) {
	if !e.hasGone {
		if e.gone, err = s.goneFrom(ctx, q, org); err != nil {
			return nil, err
		}
		e.hasGone = true
	}
	return e.gone, nil
}

// joinedByPeople are the devices that a person has made of two. That takes no password, so what's known about one of the two
// says nothing about the addresses of the other, and nothing gets a login for it. Those that were taken apart again are in
// there too, until it has been worked out anew what each of them is.
func joinedByPeople(ctx context.Context, tx pgx.Tx, orgID string) (map[string]bool, error) {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT coalesce(a.new_device_id, d.id) FROM (
			SELECT unnest(ARRAY[m.device_id, m.other_device_id]) AS id, m.undone_at IS NULL AS stands FROM device_decisions m WHERE m.org_id = $1 AND m.kind = 'merge') d
			LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = d.id
		WHERE d.stands OR EXISTS (SELECT 1 FROM classify_queue q WHERE q.org_id = $1 AND q.device_id = coalesce(a.new_device_id, d.id))
			OR EXISTS (SELECT 1 FROM device_types t WHERE t.org_id = $1 AND t.device_id = coalesce(a.new_device_id, d.id) AND t.wait_at IS NOT NULL)`, orgID)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("reading what people have made one: %w", err)
	}
	joined := map[string]bool{}
	for _, id := range ids {
		joined[id] = true
	}
	return joined, nil
}

// gearMACOwner follows device_own_announcements. A local owner overrides the
// global record even when that owner is a different device.
func gearMACOwner(space string) string {
	return "(m.address_space_id = " + space + " OR (m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = m.org_id AND o.mac = m.mac AND o.address_space_id = " + space + ")))"
}

// succeeds goes through the addresses where somebody with another MAC address is taken for gear that was there, with the MAC addresses of that gear.
func succeeds(ctx context.Context, q db.Querier, orgID, space string, instead map[netip.Addr]string, is func(ip netip.Addr, macs []string)) error {
	if len(instead) == 0 {
		return nil
	}
	of := map[string][]string{}
	rows, _ := q.Query(ctx, `SELECT device_id, mac::text FROM device_macs m WHERE org_id = $1 AND device_id = ANY ($2) AND `+gearMACOwner("$3"), orgID, slices.Collect(maps.Values(instead)), space)
	var device, mac string
	if _, err := pgx.ForEachRow(rows, []any{&device, &mac}, func() error { of[device] = append(of[device], mac); return nil }); err != nil {
		return fmt.Errorf("reading which MAC addresses gear had: %w", err)
	}
	for ip, device := range instead {
		is(ip, of[device])
	}
	return nil
}

// sameMaker says that whoever has a MAC address and an SNMPv3 engine now was made by the same company as gear with these MAC addresses. A switch with a new
// supervisor has both anew. A computer that got the address hasn't, whatever it says of itself.
func sameMaker(mac string, before []string, engine []byte) bool {
	by := classify.GearMaker(registration(mac))
	return by != "" && by == engineMaker(engine) && !ofAnAddress(engine) && slices.ContainsFunc(before, func(m string) bool { return classify.GearMaker(registration(m)) == by })
}

// gearMarks are how somebody has said that they're a switch, by the protocol.
var gearMarks = map[string]apiv1.GearMark{"lldp": apiv1.GearMark_GEAR_MARK_LLDP, "cdp": apiv1.GearMark_GEAR_MARK_CDP, "edp": apiv1.GearMark_GEAR_MARK_EDP}

func (f *find) marked(by apiv1.GearMark) {
	if !slices.Contains(f.Marks, by) {
		f.Marks = append(f.Marks, by)
		slices.Sort(f.Marks)
	}
}

// networkMarked reports whether a mark comes from the network itself (LLDP, CDP, EDP, or automatic
// classification), rather than an editor's manual type choice (GEAR_MARK_CHOSEN). An editor's
// choice takes no password, so it is no reason to send an SNMP login.
func networkMarked(m apiv1.GearMark) bool {
	return m == apiv1.GearMark_GEAR_MARK_LLDP || m == apiv1.GearMark_GEAR_MARK_CDP || m == apiv1.GearMark_GEAR_MARK_EDP || m == apiv1.GearMark_GEAR_MARK_CLASSIFIED
}
