package api

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/oui"
)

// An administrator can say of a management network that its community string is sent by itself to the network gear that's found there.
// Whoever can listen there can read it, and the page says so. It's a press for each of those devices that nobody has to make, with
// everything that a press is checked for: who has the address, and which eye reads it.
//
// Nobody signs anything over SNMPv2c, so there's no first look that's kept apart, as with SNMPv3. The device is read right away, and its
// first look is the time until it has said what it is. Only so many are taken at once. What comes of each is settled after that: it's
// read on, it's one that's read at another address already, it's no gear, or it doesn't answer. The latter two aren't kept as devices.

const (
	// nobodyAnswers is after how many in a network that don't answer the community string is taken for a wrong one, if nothing does, and
	// nobodyPause how long to wait then before the next ones are asked.
	nobodyAnswers, nobodyPause = 10, time.Hour
	// defaultFirstLooks is how many can be taken at once in one organization.
	defaultFirstLooks = 4
	// silentLook is how long one takes that isn't answered: its eye has asked three times by then. unaskedLook is how long to wait for an
	// eye that doesn't ask at all.
	silentLook, unaskedLook = 5 * time.Minute, 30 * time.Minute
	// lookedLong is after how long it's over in any case, for what doesn't say all that it could.
	lookedLong = 30 * time.Minute
	// silentAgain is after how long something is asked again that hasn't answered once, and stillSilent if it hasn't more often.
	silentAgain, stillSilent = 24 * time.Hour, 7 * 24 * time.Hour
)

// wantsV2C reports whether something may be sent the community string of its network without a press. It has to say itself that it's
// gear, over LLDP, CDP or EDP, and be who has the address (see canHaveAnnounced), or its MAC address has to be of a maker that makes little else. If they make much else, it has to look
// like gear too. A person's word about what it is takes no password, so it doesn't count.
func (n *gearNetwork) wantsV2C(f *find) bool {
	offer := f.GetV2C()
	// Whoever announces that it's a switch can be a computer. That's known once it has been worked out what it is.
	if f.Record != nil || offer == nil || offer.GetCannot() != "" || len(offer.GetLogins()) == 0 || !n.allows(offer.GetEye().GetId(), offer.GetLogins()[0].GetId()) || f.other || f.single || !f.classified || n.choice(f).wanted == "leave" || len(f.deleted) > 0 {
		return false
	}
	if last := n.lastTry(f); last != nil && last.partOfRetired() && last.ended != nil && n.now.Before(last.ended.Add(n.untilNext(f, last))) {
		return false
	}
	// What went out of service and is back by its MAC address is gear. By its engine ID, that's only good for a login of SNMPv3.
	if (f.goneSince.IsZero() || f.goneEngine != "") && (f.somebodyElse || !f.saysItsGear()) && !n.madeForThat(f) && !f.trace.moved() {
		return false
	}
	if !f.heldUntil.IsZero() {
		return false // gear was seen there, and it's somebody else who would get it
	}
	if next := n.silentUntil(f, offer.GetLogins()[0].GetId()); n.now.Before(next) {
		return false
	}
	if slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.v3 }) {
		// It's asked with the better login first.
		return f.GetState() == apiv1.GearState_GEAR_STATE_UNREACHABLE || f.GetState() == apiv1.GearState_GEAR_STATE_REFUSED
	}
	return f.GetState() == apiv1.GearState_GEAR_STATE_WAITS || f.GetState() == apiv1.GearState_GEAR_STATE_UNREACHABLE
}

// saysItsGear reports whether something has announced itself at its address over LLDP, CDP or EDP. See somebodyElse.
func (f *find) saysItsGear() bool {
	return f.has(apiv1.GearMark_GEAR_MARK_LLDP, apiv1.GearMark_GEAR_MARK_CDP, apiv1.GearMark_GEAR_MARK_EDP)
}

func (f *find) has(marks ...apiv1.GearMark) bool {
	return slices.ContainsFunc(f.Marks, func(m apiv1.GearMark) bool { return slices.Contains(marks, m) })
}

// madeForThat reports whether what's offered over SNMPv2c is gear by its MAC address: by its maker, and if that makes much else, by what the
// network shows. Without a MAC address, nobody can tell who's there but the device itself.
func (n *gearNetwork) madeForThat(f *find) bool {
	o := f.GetV2C()
	return !o.GetForAddress() && f.has(apiv1.GearMark_GEAR_MARK_MAC_MAKER) && (onlyGear(o.GetMac()) || f.has(apiv1.GearMark_GEAR_MARK_CLASSIFIED))
}

// onlyGear reports whether a MAC address is of a maker who makes network gear, and little else.
func onlyGear(mac string) bool {
	m, err := identity.ParseMAC(mac)
	if err != nil {
		return false
	}
	by := oui.Embedded().Lookup(m).Registered
	return classify.MakesNetworkGear(by) && !classify.MakesMuchElse(by)
}

// silentUntil is when something is asked again that hasn't answered a community string, or zero.
func (n *gearNetwork) silentUntil(f *find, login string) (next time.Time) {
	i := slices.IndexFunc(n.logins, func(l gearLogin) bool { return l.id == login })
	if i < 0 {
		return time.Time{}
	}
	silent := 0
	for _, t := range n.triesOf(f) { // the last one first
		if t.login != login || !t.entered.Equal(n.logins[i].entered) || t.ended == nil || t.state != "silent" {
			continue
		}
		if silent++; silent == 1 {
			if next = t.ended.Add(silentAgain); !f.goneSince.IsZero() {
				return next
			}
		} else {
			return next.Add(stillSilent - silentAgain)
		}
	}
	return next
}

// silentTwice says that something hasn't answered the community string of its network twice.
func (n *gearNetwork) silentTwice(f *find) bool {
	silent := 0
	for _, t := range n.triesOf(f) {
		if t.state == "silent" && slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.v2c && l.id == t.login && l.entered.Equal(t.entered) }) {
			silent++
		}
	}
	return silent >= 2
}

// sendV2C settles what the first looks have come to, and takes others.
func (t *tender) sendV2C(ctx context.Context) error {
	free, err := t.settleV2C(ctx)
	if err != nil {
		return err
	}
	rows, _ := t.tx.Query(ctx, `SELECT management_network_id FROM management_networks WHERE org_id = $1 AND left_alone_at IS NULL AND v2c_sent_by_itself_since IS NOT NULL ORDER BY 1`, t.org)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for networks whose community string is sent by itself: %w", err)
	}
	for _, id := range ids {
		if free <= 0 {
			return nil
		}
		took := 0
		if err := t.alone(ctx, "reading gear over SNMPv2c by itself", id, func(ctx context.Context) (err error) { took, err = t.sendV2CIn(ctx, id, free); return err }); err != nil {
			return err
		}
		free -= took
	}
	return nil
}

func (t *tender) sendV2CIn(ctx context.Context, id string, most int) (took int, err error) {
	m, err := getManagementNetwork(ctx, t.tx, t.org, id)
	if err != nil {
		return 0, err
	}
	n, err := t.loadGearNetwork(ctx, t.tx, t.org, m, t.round)
	if err != nil {
		return 0, err
	}
	list, err := t.gearIn(ctx, t.tx, t.org, n)
	if err != nil {
		return 0, err
	}
	if list, err = t.offerV2C(ctx, t.tx, t.org, n, list); err != nil {
		return 0, err
	}
	list = slices.DeleteFunc(list, func(f *find) bool { return !n.wantsV2C(f) })
	if until, err := t.wrongString(ctx, n, list); err != nil || !until.IsZero() {
		return 0, err
	}
	if list, err = t.notForUs(ctx, n, list); err != nil || len(list) == 0 {
		return 0, err
	}
	// Those that say themselves what they are come first, and then those that nobody has asked yet.
	rank := func(f *find) int {
		out := 0
		if !f.strong {
			out++
		}
		if n.lastTry(f) != nil {
			out += 2
		}
		return out
	}
	slices.SortStableFunc(list, func(a, b *find) int { return cmp.Compare(rank(a), rank(b)) })
	all := make([]*chosen, 0, most)
	for _, f := range list[:min(len(list), most)] {
		offer := f.GetV2C()
		at, err := netip.ParseAddr(offer.GetIpAddress())
		if err != nil {
			return 0, fmt.Errorf("reading an address: %w", err)
		}
		all = append(all, &chosen{at: at, mac: offer.GetMac(), gear: f, eye: offer.GetEye(), by: offer.GetEye().GetId(), routed: offer.GetRouted(), byItself: true})
	}
	login := list[0].GetV2C().GetLogins()[0]
	if err := t.press(ctx, t.tx, t.org, m, login.GetId(), all); err != nil {
		return 0, err
	}
	if err := t.takeBack(ctx, t.tx, t.org, all); err != nil {
		return 0, err
	}
	for _, c := range all {
		if c.why != "" {
			t.log.InfoContext(ctx, "gear isn't read over SNMPv2c by itself", "management_network", id, "address", c.at, "why", c.why)
			continue
		}
		took++
		t.eyes[c.eye.GetId()] = true
	}
	return took, nil
}

// wrongString says until when to wait because nothing in a network answers its community string, or zero: if the first ten don't, it's probably
// the wrong one, and it goes on slowly. Once somebody has entered another one, that's over.
func (t *tender) wrongString(ctx context.Context, n *gearNetwork, list []*find) (until time.Time, err error) {
	if len(list) == 0 {
		return until, nil
	}
	var last *time.Time
	if err := t.tx.QueryRow(ctx, `SELECT CASE WHEN count(DISTINCT x.ip) >= $4 AND max(x.ended_at) > $5 AND NOT EXISTS (SELECT 1 FROM infrastructure_snmp s JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) JOIN infrastructure_state a USING (org_id, infrastructure_device_id)
				JOIN snmp_logins l ON l.org_id = s.org_id AND l.login_id = s.login_id
				WHERE s.org_id = $1 AND s.login_id = $3 AND d.address_space_id = $6 AND d.address <<= $7::cidr AND a.answered_at > l.entered_at) THEN max(x.ended_at) END
		FROM gear_tries x JOIN snmp_logins l ON l.org_id = x.org_id AND l.login_id = x.login_id AND l.entered_at = x.login_entered_at
		WHERE x.org_id = $1 AND x.management_network_id = $2 AND x.login_id = $3 AND x.state = 'silent'`, t.org, n.GetManagementNetworkId(), list[0].GetV2C().GetLogins()[0].GetId(), nobodyAnswers, t.at.Add(-nobodyPause), n.space, n.cidr).Scan(&last); err != nil {
		return until, fmt.Errorf("looking whether anything answers a community string: %w", err)
	}
	if last != nil {
		until = last.Add(nobodyPause)
	}
	return until, nil
}

const visitorGear = `EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = $1 AND v.address_space_id = $2 AND v.cidr >>= u.ip::inet AND v.removed_at IS NULL)
		OR EXISTS (SELECT 1 FROM devices d WHERE d.org_id = $1 AND d.device_id = u.device AND is_visitor(d.org_id, d.device_id))`

func (t *tender) withoutVisitors(ctx context.Context, n *gearNetwork, list []*find) ([]*find, error) {
	var ips, devices []string
	for _, f := range list {
		// What's unclear isn't due, and settle can have it asked again.
		if f.login == "" && f.GetState() != apiv1.GearState_GEAR_STATE_UNCLEAR || f.pressed {
			continue
		}
		ips = append(ips, f.target.ip.String())
		devices = append(devices, f.GetDevice().GetId())
	}
	if len(ips) == 0 {
		return list, nil
	}
	rows, _ := t.tx.Query(ctx, `SELECT u.ip FROM unnest($3::text[], $4::text[]) u (ip,device) WHERE `+visitorGear, t.org, n.space, ips, devices)
	visitors, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("checking for visitors before a first read: %w", err)
	}
	return slices.DeleteFunc(list, func(f *find) bool { return !f.pressed && slices.Contains(visitors, f.target.ip.String()) }), nil
}

// notForUs leaves out what's in a network for visitors, or is a visitor's. And whatever is one with a device that somebody has taken out
// of service, or that nobody is to read: by its place in the inventory, by the MAC addresses of its ports, and by the addresses that it
// says are its own. Whoever does that may have a reason not to have it asked at any of them. What's read already isn't
// asked at another address either, if it's known by its MAC address there: it's approved, or one of its ports has it.
func (t *tender) notForUs(ctx context.Context, n *gearNetwork, list []*find) ([]*find, error) {
	at, devices, macs := make([]string, len(list)), make([]string, len(list)), make([]string, len(list))
	for i, f := range list {
		at[i], devices[i], macs[i] = f.GetV2C().GetIpAddress(), f.GetDevice().GetId(), f.GetV2C().GetMac()
	}
	rows, _ := t.tx.Query(ctx, `SELECT u.ip FROM unnest($3::text[], $4::text[], $5::text[]) u (ip, device, mac) WHERE `+visitorGear+`
		OR EXISTS (SELECT 1 FROM infrastructure_devices x WHERE x.org_id = $1 AND x.poller_eye_id IS NULL AND (x.retired_after IS NULL OR NOT x.by_network) AND x.displaced_at IS NULL AND x.same_as IS NULL AND (x.device_id = u.device
			OR EXISTS (SELECT 1 FROM infrastructure_addresses a WHERE a.org_id = $1 AND a.infrastructure_device_id = x.infrastructure_device_id AND a.address_space_id = $2 AND a.ip = u.ip::inet)
			OR EXISTS (SELECT 1 FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = x.infrastructure_device_id AND nullif(u.mac, '')::macaddr = ANY (h.port_macs))))
		OR EXISTS (SELECT 1 FROM infrastructure_devices x JOIN infrastructure_snmp xs USING (org_id, infrastructure_device_id) WHERE x.org_id = $1 AND x.poller_eye_id IS NOT NULL
			AND (nullif(u.mac, '')::macaddr = ANY (xs.approved_macs) OR EXISTS (SELECT 1 FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = x.infrastructure_device_id AND nullif(u.mac, '')::macaddr = ANY (h.port_macs)))
			-- One that has been asked in vain can have moved there.
			AND (xs.first_look OR NOT `+inventory.AskedInVain("x", "$6")+`))`, t.org, n.space, at, devices, macs, t.at)
	theirs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("looking what isn't to be asked: %w", err)
	}
	return slices.DeleteFunc(list, func(f *find) bool { return slices.Contains(theirs, f.GetV2C().GetIpAddress()) }), nil
}

// v2cGear is what's read over SNMPv2c in management networks, and whatever else is in service, to compare it with.
type v2cGear struct {
	out                   *time.Time
	retired               bool
	part                  bool // a person has said that it's the same device as another one, or it was a part of a stack
	site                  string
	id, name, eye, system string
	device, typ, network  string
	space                 string
	at                    netip.Addr
	mac                   string
	login                 string
	entered               *time.Time
	nameByHand            bool
	looking               bool // its first look isn't over
	itself                bool // it's read by itself, and hasn't been stopped
	pressed               time.Time
	answered, asked       *time.Time
	attached              bool // its eye is in its network
	moves                 bool // it's read because of its network, so that can say where it is
	whole                 bool // it has said what it's made of, and which addresses it has
	hardware.Facts
	own []netip.Addr
}

// settleV2C says what the first looks have come to, and returns how many others may be taken.
func (t *tender) settleV2C(ctx context.Context) (free int, err error) {
	free = t.cfg.FirstLooks
	all, err := t.v2cGear(ctx)
	if err != nil {
		return 0, err
	}
	for i := range all {
		d := &all[i]
		if d.out != nil {
			continue
		}
		if !d.looking {
			// A computer can announce that it's a switch, and answer, before it's known to be one.
			if d.itself && d.answered != nil && d.typ != "" && gearTypes[d.typ] == "" {
				if err := t.stopV2C(ctx, d); err != nil {
					return 0, err
				}
			}
			continue
		}
		over := false
		if err := t.alone(ctx, "settling a first look over SNMPv2c", d.id, func(ctx context.Context) (err error) { over, err = t.settleOne(ctx, d, all); return err }); err != nil {
			return 0, err
		}
		if !over {
			free--
		}
	}
	return free, nil
}

func (t *tender) settleOne(ctx context.Context, d *v2cGear, all []v2cGear) (over bool, err error) {
	since := t.at.Sub(d.pressed)
	switch {
	case d.answered == nil && d.typ != "" && gearTypes[d.typ] == "":
		return true, t.notKept(ctx, d, "dropped", "it's something else than network gear", "")
	case d.answered == nil && d.asked != nil && since >= silentLook: // the record is new, so that was since then, by whatever clock
		return true, t.notKept(ctx, d, "silent", "it hasn't answered the community string", "")
	case d.answered == nil && since >= unaskedLook:
		return true, t.notKept(ctx, d, "dropped", "its eye hasn't asked it", "")
	case d.answered == nil || !d.whole && since < lookedLong:
		return false, nil
	}
	for i := range all {
		o := &all[i]
		if o.out != nil || o.id == d.id || o.looking && (o.pressed.After(d.pressed) || o.pressed.Equal(d.pressed) && o.id > d.id) {
			continue // that one is the one that gives way
		}
		if !d.oneWith(o) {
			continue
		}
		if o.moves && (o.answered == nil || o.asked != nil && o.asked.After(*o.answered)) {
			return true, t.moveV2C(ctx, d, o)
		}
		return true, t.notKept(ctx, d, "done", "", o.id)
	}
	// One retired owner is enough only when the hardware identifies it.
	// A person's stop or a second possible owner needs a decision.
	var back *v2cGear
	for i := range all {
		o := &all[i]
		if o.out == nil || o.part {
			continue
		}
		same := hardware.Compare(o.Facts, d.Facts)
		if o.at == d.at && o.space == d.space {
			same = hardware.CompareHere(o.Facts, d.Facts)
		}
		if o.retired && o.moves && (same == hardware.Same || same == hardware.Unclear && o.Shares(d.Facts)) {
			// Its serial numbers come about a minute after its ports. A stack is only all there with those.
			if len(o.Serials) > 0 && len(d.Serials) == 0 && since < lookedLong {
				return false, nil
			}
			if same != hardware.Same || !wholeAgain(o.Facts, d.Facts) {
				return t.partOverV2C(ctx, d, o)
			}
		}
		if same != hardware.Same {
			continue
		}
		if back != nil || !o.retired || !o.moves || o.login == "" || o.login != d.login || !d.pressed.After(*o.out) || !d.answered.After(*o.out) {
			return true, t.notKept(ctx, d, "unclear", "it looks like gear that's out of service", o.id)
		}
		back = o
	}
	if back != nil {
		return true, t.moveV2C(ctx, d, back)
	}
	name := d.name
	if !d.nameByHand {
		var model, maker string
		if d.device != "" && usableGearName(d.system, "", "") != "" {
			facts, err := t.loadGearModelMaker(ctx, []string{d.device})
			if err != nil {
				return false, err
			}
			model, maker = facts[d.device].model, facts[d.device].maker
		}
		if want := usableGearName(d.system, model, maker); want != "" {
			if name, err = freeGearNameExcluding(ctx, t.tx, t.org, d.id, want, d.at.String()); err != nil {
				return false, err
			}
		} else if identity.Nobodys(d.name) {
			if name, err = freeGearNameExcluding(ctx, t.tx, t.org, d.id, "", d.at.String()); err != nil {
				return false, err
			}
		}
	}
	if err := t.exec(ctx, "ending a first look over SNMPv2c", `UPDATE infrastructure_devices SET name = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, d.id, name); err != nil {
		return false, err
	}
	if err := t.exec(ctx, "ending a first look over SNMPv2c", `UPDATE infrastructure_snmp SET first_look = false WHERE org_id = $1 AND infrastructure_device_id = $2`, d.id); err != nil {
		return false, err
	}
	if d.typ != "" && gearTypes[d.typ] == "" {
		if err := t.stopV2C(ctx, d); err != nil {
			return false, err
		}
	}
	d.looking = false
	return true, t.logged(ctx, logged{"switch.read_by_itself", d.id, name, map[string]any{"address": d.at.String()}})
}

// partOverV2C is answersAgain for SNMPv2c.
func (t *tender) partOverV2C(ctx context.Context, d, o *v2cGear) (over bool, err error) {
	since := d.pressed
	if err := t.tx.QueryRow(ctx, `SELECT least($5, min(made_at)) FROM gear_tries WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND looks_like = $4 AND made_at > $6`,
		t.org, d.space, d.at, o.id, d.pressed, *o.out).Scan(&since); err != nil {
		return false, fmt.Errorf("looking since when something looks like retired gear: %w", err)
	}
	if t.at.Sub(since) < askPeopleAfter {
		return true, t.notKept(ctx, d, "dropped", partWords(o.name), o.id)
	}
	return true, t.notKept(ctx, d, "unclear", "it looks like gear that's out of service", o.id)
}

// stopV2C has nobody send the community string any more to what was read by itself and is no network gear, until somebody presses for it.
func (t *tender) stopV2C(ctx context.Context, d *v2cGear) error {
	t.eyes[d.eye] = true
	delete(t.eyes, "")
	t.log.InfoContext(ctx, "a device that was read over SNMPv2c by itself is no network gear, so it isn't asked any more", "infrastructure_device", d.id, "type", d.typ)
	return t.exec(ctx, "stopping to read what's no gear", `UPDATE infrastructure_snmp SET stopped_by_itself = 'no_gear' WHERE org_id = $1 AND infrastructure_device_id = $2`, d.id)
}

// oneWith reports whether what answers at two addresses is one device: by its hardware, or because each lists the address of the other.
// Two VLANs of a switch are like that, and a management port. Nobody has signed any of that, but nothing follows from it either than that
// one of the addresses isn't asked.
func (d *v2cGear) oneWith(o *v2cGear) bool {
	return hardware.OneSwitch(hardware.Answer{Facts: o.Facts, At: o.at, Space: o.space, Own: o.own}, hardware.Answer{Facts: d.Facts, At: d.at, Space: d.space, Own: d.own})
}

// moveV2C has a switch read on at the address where its hardware was found, because it doesn't answer at its old one any more.
func (t *tender) moveV2C(ctx context.Context, d, o *v2cGear) error {
	t.eyes[d.eye], t.eyes[o.eye] = true, true
	delete(t.eyes, "")
	if err := t.exec(ctx, "taking away what was only looked at", `DELETE FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2`, d.id); err != nil {
		return err
	}
	if o.out != nil {
		if err := t.returning(ctx, o.id, d.at.String(), d.site); err != nil {
			return err
		}
	}
	if err := t.exec(ctx, "noting where a device has moved", `UPDATE infrastructure_devices SET address = $3, address_space_id = $4, poller_eye_id = $5 WHERE org_id = $1 AND infrastructure_device_id = $2`, o.id, d.at, d.space, d.eye); err != nil {
		return err
	}
	if err := t.exec(ctx, "noting whom a login is for", `UPDATE infrastructure_snmp SET approved_macs = CASE WHEN $3 = '' THEN '{}'::macaddr[] ELSE ARRAY[nullif($3, '')::macaddr] END, pressed_address_at = CASE WHEN $3 = '' THEN $4::timestamptz END,
		address_approved_at = $4, pressed_attached = $5, contest_held_at = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, o.id, d.mac, t.at, d.attached); err != nil {
		return err
	}
	if o.at != d.at || o.space != d.space { // what's back after it was out of service can be where it was
		if err := movedFrom(ctx, t.tx, t.org, o.id, o.space, o.at); err != nil {
			return err
		}
	}
	if o.out != nil {
		return nil
	}
	return t.logged(ctx, logged{"switch.moved_by_itself", o.id, o.name, map[string]any{"address": []string{o.at.String(), d.at.String()}}})
}

// notKept takes something away again that was only looked at, and remembers what came of it with the tries.
func (t *tender) notKept(ctx context.Context, d *v2cGear, state, why, like string) error {
	t.eyes[d.eye] = true
	if d.network != "" && d.login != "" && d.entered != nil {
		if err := t.exec(ctx, "remembering a first look over SNMPv2c", `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at, looks_like, why, put_away)
			VALUES ($1, $2, $3, $4, $5, nullif($6, '')::macaddr, $7, $8, $9, '', false, $10, $11, $12, nullif($13, ''), $14, true)`,
			db.NewID(), d.network, d.space, d.at, d.mac, d.eye, d.login, *d.entered, state, d.pressed, t.at, like, why); err != nil {
			return err
		}
	}
	t.log.InfoContext(ctx, "a device isn't read over SNMPv2c by itself after its first look", "address", d.at, "state", state, "why", why, "one_with", like)
	return t.exec(ctx, "taking away what was only looked at", `DELETE FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2`, d.id)
}

func (t *tender) v2cGear(ctx context.Context) ([]v2cGear, error) {
	var looking bool
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_snmp WHERE org_id = $1 AND sent_by_itself)`, t.org).Scan(&looking); err != nil {
		return nil, fmt.Errorf("looking for first looks over SNMPv2c: %w", err)
	}
	if !looking {
		return nil, nil
	}
	rows, _ := t.tx.Query(ctx, `SELECT d.out_of_service_at, d.retired_after IS NOT NULL AND d.same_as IS NULL AND d.split_into IS NULL AND h.part_since IS NULL AND `+mayuse.NobodyDeleted("d")+`, d.same_as IS NOT NULL, d.site_id, d.infrastructure_device_id, d.name, coalesce(d.poller_eye_id, ''), coalesce(a.system_name, ''), coalesce(d.device_id, ''), coalesce(y.network_type, ''), coalesce(m.management_network_id, ''), d.address_space_id, d.address,
			coalesce(s.approved_macs[1]::text, ''), coalesce(s.login_id, ''), l.entered_at, d.name_by_hand, coalesce(s.first_look, false), coalesce(s.sent_by_itself AND s.stopped_by_itself = '', false), coalesce(s.address_approved_at, d.created_at), a.answered_at,
			(SELECT max(u.at) FROM infrastructure_unanswered_days u WHERE u.org_id = $1 AND u.infrastructure_device_id = d.infrastructure_device_id), a.interfaces_at IS NOT NULL AND a.addresses_at IS NOT NULL,
			coalesce(s.pressed_attached, false), d.by_network AND coalesce((`+mayuse.VersionInUse("s")+`) <> 'v3', false) AND NOT coalesce(s.first_look, false),
			coalesce(h.serial_numbers, '{}'), coalesce(h.port_macs, '{}'), ARRAY(SELECT ia.ip FROM infrastructure_addresses ia WHERE ia.org_id = $1 AND ia.infrastructure_device_id = d.infrastructure_device_id)
		FROM infrastructure_devices d LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) LEFT JOIN infrastructure_state a USING (org_id, infrastructure_device_id)
			LEFT JOIN device_types y ON y.org_id = d.org_id AND y.device_id = coalesce(d.device_id, (SELECT b.device_id FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND NOT b.contested LIMIT 1))
			LEFT JOIN snmp_logins l ON l.org_id = d.org_id AND l.login_id = s.login_id
			LEFT JOIN management_networks m ON m.org_id = d.org_id AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address
			LEFT JOIN LATERAL (SELECT x.part_since,x.serial_numbers, x.port_macs FROM infrastructure_hardware x WHERE x.org_id = $1 AND x.infrastructure_device_id = d.infrastructure_device_id ORDER BY x.first_at DESC LIMIT 1) h ON true
		WHERE d.org_id = $1 AND (d.out_of_service_at IS NOT NULL OR `+inventory.InService("d")+` AND (NOT d.by_network OR `+mayuse.NobodyDeleted("d")+`)) ORDER BY d.infrastructure_device_id COLLATE "C"`, t.org)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d v2cGear, err error) {
		var macs []net.HardwareAddr
		if err := row.Scan(&d.out, &d.retired, &d.part, &d.site, &d.id, &d.name, &d.eye, &d.system, &d.device, &d.typ, &d.network, &d.space, &d.at, &d.mac, &d.login, &d.entered, &d.nameByHand, &d.looking, &d.itself, &d.pressed, &d.answered, &d.asked, &d.whole, &d.attached, &d.moves, &d.Serials, &macs, &d.own); err != nil {
			return d, err
		}
		d.at = d.at.Unmap()
		for i := range d.own {
			d.own[i] = d.own[i].Unmap()
		}
		for _, m := range macs {
			if len(m) == len(identity.MAC{}) {
				d.Ports = append(d.Ports, identity.MAC(m))
			}
		}
		return d, nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading what's looked at over SNMPv2c: %w", err)
	}
	return all, nil
}

// soonWords says of what's sent the community string by itself, and hasn't been yet, that it takes nobody for that. It goes by what sendV2C goes
// by, so it says so only of what has its turn.
func (s infrastructureService) soonWords(ctx context.Context, tx pgx.Tx, orgID string, n *gearNetwork, list []*find) error {
	if !n.sendsV2C || !s.cfg.ReadsGear {
		return nil
	}
	var soon []*find
	for _, f := range list {
		if n.wantsV2C(f) {
			soon = append(soon, f)
		}
	}
	t := &tender{infrastructureService: s, tx: tx, org: orgID, at: s.now()}
	until, err := t.wrongString(ctx, n, soon)
	if err != nil {
		return err
	}
	if soon, err = t.notForUs(ctx, n, soon); err != nil {
		return err
	}
	for _, f := range soon {
		f.Scheduled = until.IsZero()
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_WAITS, "it's read by itself over SNMPv2c, and its turn is soon", "wait a few minutes. Only some are asked at a time"
		if !f.GetScheduled() {
			f.NextTryAt = timestamp(&until)
			f.Why, f.Help = "nothing in this network has answered the community string yet, so the others are only asked after an hour", "check the community string of the network's login"
		}
	}
	return nil
}

// heldWords says of gear in a network that sends its community string by itself that it isn't sent, because somebody else has the address where it
// was seen. That stays so for as long as they do.
func (n *gearNetwork) heldWords(f *find) {
	if n.sendsV2C && !f.heldUntil.IsZero() && f.login == "" && f.Record == nil && f.GetV2C() != nil && f.GetV2C().GetCannot() == "" &&
		(f.GetState() == apiv1.GearState_GEAR_STATE_WAITS || f.GetState() == apiv1.GearState_GEAR_STATE_UNREACHABLE) {
		f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_WAITS, twoHere, ""
	}
}

// silentWords says of what's offered over SNMPv2c that it hasn't answered the community string yet, and when it's asked again.
func (n *gearNetwork) silentWords(f *find) {
	if f.Record != nil || f.GetV2C() == nil || len(f.GetV2C().GetLogins()) == 0 || f.GetState() == apiv1.GearState_GEAR_STATE_NOT_WANTED {
		return
	}
	next := n.silentUntil(f, f.GetV2C().GetLogins()[0].GetId())
	if next.IsZero() {
		return
	}
	f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_UNREACHABLE, mayuse.NoAnswer.Because(mayuse.About{}), mayuse.NoAnswer.Help(mayuse.About{})
	if n.sendsV2C && next.After(n.now) {
		f.NextTryAt = timestamp(&next)
	}
}
