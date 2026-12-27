package mayuse

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Device is a device that an eye reads, or should.
type Device struct {
	ID, Eye string
	Asked
	// Withheld is why the eye's newest config is without the login, or "".
	Withheld Reason
	// Engine is the SNMPv3 engine that has signed there with this login, and MACs are the approved MAC addresses for the
	// eye to compare before sending SNMPv2c, if the eye has an attached IPv4 range covering the device.
	Engine []byte
	MACs   []net.HardwareAddr
	// Last is its engine from before it went out of service, if it's back without having been read since. It was silent for weeks, and nobody has
	// said that whoever has the address by now is the same device.
	Last []byte
	// Strange says that its own login has to stay with the engine that has signed: MAC addresses were approved for the
	// device, and nobody sees one of them at its address. So another engine there is another device until somebody says
	// otherwise. A network's login is for whatever gear is there, so it doesn't matter for that.
	Strange bool
	// Asks says that its eye looks who has the address before it sends the login to another engine than the one that has signed. OwnMACs
	// are those that may have it then: what the device lists itself and an eye has seen there, and what somebody has approved.
	Asks    bool
	OwnMACs []net.HardwareAddr
	// Told is what the eye's newest config says about that.
	Told Only
	// Next is the login that takes the place of this one, once it has worked. Nil if it isn't being changed, or if this one
	// is new already.
	Next *Version
	// NextWithheld is why the eye's newest config is without that one, or "". Nil: it says nothing about one.
	NextWithheld *Reason
	// ContestHeld reports whether infrastructure_snmp.contest_held_at is currently recorded.
	ContestHeld bool
	// PressOver says that a press for its address is over, because somebody has seen a MAC address there.
	PressOver bool
}

// Given says which login of a device its eye may have now. While it's being changed, that can be both, or either of them.
type Given struct {
	Login, Next bool
	// Why is why it doesn't have the one that it's read with, and NextWhy the same for the one that takes its place. Each can
	// be kept back while the other one goes out, and then there's something to do about just that one.
	Why, NextWhy Reason
}

// Given decides about both logins of a device. Nobody has answered to the new one yet, so it never goes out while two have
// the address.
func (d Device) Given() Given {
	g := Given{Why: May(d.Asked)}
	g.Login = g.Why == Yes
	if d.Next != nil {
		next := d.Asked
		next.Login, next.Proven = *d.Next, false
		g.NextWhy = May(next)
		g.Next = g.NextWhy == Yes
	}
	return g
}

// Stale says that the eye's newest config isn't what it would be by now: one of the logins may be used again, or may not any
// more, or is for somebody else.
func (d Device) Stale() bool {
	g := d.Given()
	return g.Why != d.Withheld || !d.Only().Equal(d.Told) || d.Next != nil && (d.NextWithheld == nil || g.NextWhy != *d.NextWithheld)
}

// Claimed says that somebody else says they have the address of a device that goes on being read, because it has proved
// itself. People have to know.
func (d Device) Claimed() bool { return May(d.Asked) == Yes && d.Only().Engine != nil && d.disputed() }

// disputed says that it isn't clear who has the address. What an administrator has set by hand isn't in doubt because of
// what we only conclude.
func (d Device) disputed() bool {
	return d.Contested || d.ContestedSilent || !d.ByHand && (d.Unsettled || d.OurOwn)
}

// Only is who may have a login, if it isn't for whoever is at the address: an SNMPv3 engine, or approved MAC addresses.
type Only struct {
	Engine []byte
	MACs   []net.HardwareAddr
	// Tied says that the eye goes by the engine and Own together: another engine gets the login if only addresses of Own answer there.
	Tied bool
	Own  []net.HardwareAddr
}

// FirstMAC returns the first approved MAC, or nil.
func (o Only) FirstMAC() net.HardwareAddr {
	if len(o.MACs) == 0 {
		return nil
	}
	return o.MACs[0]
}

// Equal reports whether two say the same.
func (o Only) Equal(other Only) bool {
	same := func(a, b net.HardwareAddr) bool { return bytes.Equal(a, b) }
	return bytes.Equal(o.Engine, other.Engine) && o.Tied == other.Tied && slices.EqualFunc(o.MACs, other.MACs, same) && slices.EqualFunc(o.Own, other.Own, same)
}

// Only returns who may have the device's login: the engine that has signed there. Access points can make up another one whenever they start,
// so the eye looks then whether it's the device's own MAC address that answers. That goes for a new login too, before it has worked. An older
// eye doesn't look, so for that it's whichever engine there is, unless two have the address: the one that has signed is why the login may go
// out at all then. A community string can be read by whoever gets it, so an eye that can ask who has the address does so each time against the
// approved MACs.
func (d Device) Only() Only {
	g := d.Given()
	v3 := g.Login && d.Login != V2C || g.Next && *d.Next != V2C
	switch {
	case v3 && d.Asks:
		only := Only{Engine: d.Engine, Tied: true, Own: d.OwnMACs}
		if len(d.Last) > 0 {
			only.Engine = d.Last
		}
		if g.Login && d.Login == V2C {
			only.MACs = d.MACs // it's read with that one until the new one has worked
		}
		return only
	case !g.Login:
		return Only{} // the new one is a user of SNMPv3 then, and isn't out while two have the address
	case d.Login != V2C && len(d.Last) > 0:
		return Only{Engine: d.Last}
	// A login of its own that's kept back from other engines can be let go by whoever approves the MAC address that's there.
	case d.Login != V2C && (d.disputed() || d.ByHand && d.Proven && d.Strange):
		return Only{Engine: d.Engine}
	case d.Login == V2C:
		return Only{MACs: d.MACs}
	}
	return Only{}
}

// factsSQL has a row for each device that an eye ($2) reads, or any of them if that's empty, with what May asks about.
// $1 is the organization.
//
// Most were set by an administrator, with the password. Those that are read because of a management network have to be in
// one that still names their login and their eye. Whether the eye can get there is checked whenever somebody changes a
// setting, so nobody asks again here.
var factsSQL = `
	SELECT d.infrastructure_device_id, d.poller_eye_id, s.withheld, s.port, s.version, s.priv_protocol, CASE WHEN ` + OldInUse("s") + ` THEN s.old_version END, coalesce(s.old_priv_protocol, ''), s.next_withheld,
		EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = d.poller_eye_id AND k.revoked_at IS NULL AND k.approved) AS let_in,
		EXISTS (SELECT 1 FROM eye_addresses a WHERE a.org_id = $1 AND a.eye_id = d.poller_eye_id) AS says_where,
		-- Only days count on which it was asked. While its eye is off, nobody else has the address because of that.
		(` + VersionInUse("s") + `) <> 'v3' AND coalesce((SELECT count(*) >= 7 AND max(u.at) >= max(l.since) + interval '7 days'
			FROM (SELECT greatest(s.address_approved_at, (SELECT t.answered_at FROM infrastructure_state t WHERE t.org_id = $1 AND t.infrastructure_device_id = d.infrastructure_device_id)) AS since) l
			JOIN infrastructure_unanswered_days u ON u.org_id = $1 AND u.infrastructure_device_id = d.infrastructure_device_id AND u.at > l.since), false) AS silent,
		` + aboutAddressHeld("d.address_space_id", "d.address", endedSilently("d.address_space_id", "d.address", `((s.contest_held_at IS NOT NULL AND c.covered_until >= s.contest_held_at)
			OR EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address
				AND n.contest_until IS NOT NULL AND n.contest_until <> 'infinity' AND c.covered_until = n.contest_until))`)) + `,
		s.contest_held_at IS NOT NULL AS contest_held, CASE WHEN ` + Unheard("d") + ` THEN ` + LastEngine + ` END AS last_engine,
		s.engine_id, s.told_engine, s.told_macs, s.approved_macs, s.told_tied, s.told_own_macs,
		coalesce((SELECT h.asks_for_own_macs FROM eye_heartbeats h WHERE h.org_id = $1 AND h.eye_id = d.poller_eye_id), true) AS asks, -- one that has never reported is probably new
		-- What it has signed that it has, and an eye has seen at its address, counts at once, whether or not a reading has written that down: it can
		-- have been read before anybody has seen it there, or not at all yet at this address. It has to be what the engine has signed that the
		-- login is for. What another device lists too says nothing about which of them it is.
		ARRAY(SELECT o.mac FROM (SELECT mac, true AS known, NULL::timestamptz AS last_at FROM unnest(s.own_macs) k (mac)
				-- Few have been seen at one address, and a switch can list hundreds.
				UNION ALL SELECT l.mac, false, max(l.last_at) FROM (SELECT t.mac, t.last_at FROM interface_sightings t WHERE t.org_id = $1 AND t.address_space_id = d.address_space_id AND t.ip = d.address
						UNION ALL SELECT tb.mac, tb.last_observed FROM bindings tb WHERE tb.org_id = $1 AND tb.address_space_id = d.address_space_id AND tb.ip = d.address AND tb.closed_at IS NULL AND tb.device_id IS NOT NULL AND tb.mac IS NOT NULL
							AND NOT (jsonb_array_length(tb.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(tb.sources) ts WHERE ts ->> 'method' <> 'snmp_addresses'))) l,
						LATERAL (SELECT th.engine_id, th.unclear_since, th.port_macs FROM infrastructure_hardware th WHERE th.org_id = $1 AND th.infrastructure_device_id = d.infrastructure_device_id ORDER BY th.first_at DESC LIMIT 1) h
					WHERE h.engine_id = s.engine_id AND h.unclear_since IS NULL AND NOT l.mac = ANY (s.own_macs)
						AND (l.mac = ANY (h.port_macs) OR EXISTS (SELECT 1 FROM infrastructure_interfaces ti WHERE ti.org_id = $1 AND ti.infrastructure_device_id = d.infrastructure_device_id AND ti.mac = l.mac)) GROUP BY l.mac) o
			WHERE (o.known OR o.last_at IS NOT NULL) AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces oi JOIN infrastructure_devices od USING (org_id, infrastructure_device_id)
				WHERE oi.org_id = $1 AND oi.mac = o.mac AND od.infrastructure_device_id <> d.infrastructure_device_id AND od.out_of_service_at IS NULL) ORDER BY o.known DESC, o.last_at DESC, o.mac) AS own_macs,
		s.pressed_address_at IS NOT NULL AS pressed_address, s.pressed_attached,
		-- A press for an address is over for good once somebody has seen a MAC address there, also if that one is gone again.
		s.pressed_address_at IS NOT NULL AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.mac IS NOT NULL AND NOT ` + itsOwn("b.mac") + `
			AND (b.closed_at IS NULL OR b.last_observed > s.pressed_address_at) AND ` + seenByOthers("b") + `) AS press_over,
		d.other_at IS NOT NULL AS other_hardware, s.stopped_by_itself = 'no_gear',
		-- Whether somebody else has named an approved MAC address there in the week before it last didn't answer. If a router isn't read
		-- any more, what it said last stays open, whoever has the address by now.
		EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND NOT b.contested AND b.mac = ANY (s.approved_macs)
			AND b.last_observed > (SELECT max(u.at) FROM infrastructure_unanswered_days u WHERE u.org_id = $1 AND u.infrastructure_device_id = d.infrastructure_device_id) - interval '7 days' AND ` + seenByOthers("b") + `) AS named,
		-- Attached IPv4 ranges come from configured ranges, never from volatile eye_addresses, so a re-enrolled
		-- eye before its first heartbeat or a link flap never strips OnlyMacs from the config.
		(family(d.address) = 4 AND EXISTS (SELECT 1 FROM ranges r
			WHERE r.org_id = $1 AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)) AS attached_space,
		(family(d.address) = 4 AND EXISTS (SELECT 1 FROM ranges r
			WHERE r.org_id = $1 AND r.eye_id = d.poller_eye_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)) AS attached_poller,
		-- OtherMAC goes by the address space's bindings regardless of what the polling eye says of itself,
		-- ignoring bindings whose only source is the switch's own word (snmp_addresses).
		` + CurrentMAC("$1", "d.address_space_id", "d.address") + ` AS current_mac,
		-- A press for an address is for whoever says that a MAC address that turns up there is one of its own.
		s.pressed_address_at IS NOT NULL AND EXISTS (SELECT 1 ` + bound + ` AND ` + itsOwn("b.mac") + `) AS own_mac,
		` + readThere + ` AS read_there,
		` + approvedThere + ` AS approved_there,
		` + swept("d.address_space_id", "d.address") + ` AS swept,
		` + gone + ` AS gone,
		-- Failover pair: every MAC in the active contest (in addresses.contests and any open binding) is in approved_macs.
		((` + VersionInUse("s") + `) <> 'v3' AND cardinality(s.approved_macs) >= 2 AND EXISTS (
			SELECT 1 FROM addresses n, jsonb_array_elements(n.contests) c, jsonb_array_elements_text(c -> 'macs') AS c_mac
			WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address AND n.contest_until IS NOT NULL
		) AND NOT EXISTS (
			SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address
				AND b.closed_at IS NULL AND (b.mac IS NULL OR NOT (b.mac = ANY (s.approved_macs)))
		) AND NOT EXISTS (
			SELECT 1 FROM addresses n, jsonb_array_elements(n.contests) c, jsonb_array_elements_text(c -> 'macs') AS c_mac
			WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address AND n.contest_until IS NOT NULL
				AND NOT (c_mac::macaddr = ANY (s.approved_macs))
		)) AS approved_pair,
		-- A record that was just made isn't tied to its device yet, but it's known who has the address.
		(` + tookV3("d.infrastructure_device_id", `coalesce(d.device_id, (SELECT b.device_id FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address
			AND b.closed_at IS NULL AND NOT b.contested LIMIT 1))`, "s.approved_macs") + `
			OR ` + signedThere("d.address_space_id", "d.address") + `) AS took_v3,
		d.by_network AND EXISTS (SELECT 1 FROM infrastructure_addresses ia JOIN exclusions x ON ` + ExcludesOnly("x", "ia.address_space_id", "ia.ip") + ` WHERE ia.org_id = $1 AND ia.infrastructure_device_id = d.infrastructure_device_id AND ia.ip <> d.address
			AND NOT EXISTS (SELECT 1 FROM gear_choices g JOIN management_networks w USING (org_id, management_network_id) WHERE g.org_id = $1 AND g.wanted = 'read' AND w.address_space_id = d.address_space_id AND g.ip = d.address AND ia.ip = ANY (g.despite))) AS excluded_other,
		EXISTS (SELECT 1 FROM management_networks lw WHERE lw.org_id = $1 AND lw.address_space_id = d.address_space_id AND lw.cidr >>= d.address AND lw.left_alone_at IS NOT NULL) AS left_alone,
		d.by_network AND EXISTS (SELECT 1 FROM ` + DeletedAt("d") + ` g) AS deleted, s.login_outdated,
		d.by_network, ` + inNetwork("d.address_space_id", "d.address", "d.poller_eye_id", "CASE WHEN s.login_copy = s.credentials THEN s.login_id END") + `
	FROM infrastructure_devices d
	JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
	WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND ($2 = '' OR d.poller_eye_id = $2)`

// DeletedAt is an SQL expression for FROM. Check the last answer as well as the settings ID and current MAC.
// A config can be written before the next round has noted that a restored registration is the deleted hardware.
func DeletedAt(d string) string {
	return `LATERAL (SELECT * FROM gear_deleted($1, ` + d + `.address_space_id, NULL, ` + CurrentMAC("$1", d+".address_space_id", d+".address") + `, NULL, '{}', '{}', ` + d + `.infrastructure_device_id)
		UNION SELECT g FROM (SELECT engine_id, port_macs, serial_numbers FROM infrastructure_hardware
			WHERE org_id = $1 AND infrastructure_device_id = ` + d + `.infrastructure_device_id ORDER BY first_at DESC LIMIT 1) h,
			gear_by_hardware($1, ARRAY[h.engine_id], h.port_macs, h.serial_numbers) g)`
}

// CurrentMAC is an SQL expression: the MAC address that has an IPv4 address, for SQL expressions of the organization, of its
// address space and of itself. NULL if nobody has seen one, or several have it. What only a switch says of itself doesn't count.
func CurrentMAC(org, space, ip string) string {
	return `(SELECT b.mac FROM bindings b WHERE b.org_id = ` + org + ` AND b.address_space_id = ` + space + ` AND b.ip = ` + ip + `
			AND b.closed_at IS NULL AND NOT b.contested AND family(b.ip) = 4 AND b.mac IS NOT NULL
			AND ` + seenByOthers("b") + `
			LIMIT 1)`
}

// seenByOthers is an SQL condition: a binding doesn't only come from what the device says about itself.
func seenByOthers(b string) string {
	return `NOT (jsonb_array_length(` + b + `.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(` + b + `.sources) src WHERE src ->> 'method' <> 'snmp_addresses'))`
}

// PressStands says of a device that's read over SNMPv2c because of a press whether who has its
// address now is who that was for, as far as anybody can tell: the MAC address that was shown is there, or nobody sees one there and
// the device goes on answering, or if the press was for the address, nobody sees one there. A switch that has moved is known there by
// its MAC address alone, until it's read.
func PressStands(ctx context.Context, q db.Querier, orgID, id string) (is bool, err error) {
	if err := q.QueryRow(ctx, `SELECT d.other_at IS NULL AND CASE WHEN s.approved_macs <> '{}' THEN EXISTS (SELECT 1 `+bound+` AND b.mac = ANY (s.approved_macs))
				-- Ingest has no binding for the MAC address of a switch that it knows at another address. It only notes where that was seen.
				OR (EXISTS (SELECT 1 FROM interface_sightings g WHERE g.org_id = $1 AND g.address_space_id = d.address_space_id AND g.ip = d.address AND g.mac = ANY (s.approved_macs) AND g.last_at > now() - interval '1 day')
						OR `+readThere+`) AND NOT EXISTS (SELECT 1 `+bound+` AND b.mac IS NOT NULL)
			ELSE s.pressed_address_at IS NOT NULL AND NOT EXISTS (SELECT 1 `+bound+` AND b.mac IS NOT NULL AND NOT `+itsOwn("b.mac")+`) END
		FROM infrastructure_snmp s JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE s.org_id = $1 AND s.infrastructure_device_id = $2`, orgID, id).Scan(&is); err != nil {
		return false, fmt.Errorf("mayuse: reading whom a press was for: %w", err)
	}
	return is, nil
}

// readThere is an SQL condition: the device d, with its row s of infrastructure_snmp, was at its address when it was last asked. That it
// answers there itself says as much as an entry in somebody's ARP table, and lasts as long. Routers forget who's quiet, also if an eye
// reads it all the time.
//
// It has to have said what it's made of, since somebody approved who may be there, and nothing may have contradicted that. Only time
// counts in which it was asked: while its eye is off, or its login is kept back, nobody hears from it. Once it has been asked in vain,
// it gets another question an hour later, and after a day without an answer, one a day. Otherwise nothing would ever bring it back
// after a power cut, because nobody asks what has no login. After a week, that it was there says nothing any more. Neither does it if
// somebody else was seen there since, or if a person has said to leave it alone: here, or in another network since it was approved
// here.
var readThere = `(d.displaced_at IS NULL AND EXISTS (SELECT 1 FROM infrastructure_state rt
	JOIN LATERAL (SELECT * FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1) rh ON true
	WHERE rt.org_id = $1 AND rt.infrastructure_device_id = d.infrastructure_device_id AND rt.answered_at > now() - interval '7 days'
		AND rh.last_at > s.address_approved_at AND (rh.last_at > rt.answered_at - greatest(interval '1 day', 3 * s.topology_every)
			-- After an outage, it answers before it has said what it's made of. So it does after its eye was off: then nobody has asked it in between.
			-- Whoever answers and never says it was asked, so that doesn't last.
			OR rh.last_at > now() - interval '8 days' AND (EXISTS (SELECT 1 FROM infrastructure_unanswered_days rv WHERE rv.org_id = $1 AND rv.infrastructure_device_id = d.infrastructure_device_id
					AND rv.at > rh.last_at AND rv.at > rt.answered_at - interval '2 days')
				OR NOT EXISTS (SELECT 1 FROM collection_runs rr WHERE rr.org_id = $1 AND rr.target_kind = 'device' AND rr.target = d.infrastructure_device_id AND rr.method IN ('snmp_system', 'snmp_interfaces')
					AND rr.started_at > rh.last_at + greatest(interval '1 day', 3 * s.topology_every) AND rr.started_at < rt.answered_at - interval '1 hour')))
		AND rh.unclear_since IS NULL AND (rh.serial_numbers <> '{}' OR rh.port_macs <> '{}')
		AND NOT EXISTS (SELECT 1 FROM infrastructure_unanswered_days ru WHERE ru.org_id = $1 AND ru.infrastructure_device_id = d.infrastructure_device_id
			AND ru.at > rt.answered_at + greatest(interval '1 hour', 3 * least(s.topology_every, s.fdb_every, s.neighbors_every))
			AND ru.at > now() - CASE WHEN rt.answered_at > now() - interval '1 day' THEN interval '1 hour' ELSE interval '23 hours 50 minutes' END)
		AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.last_observed > rt.answered_at
			AND b.mac <> ALL (s.approved_macs) AND NOT ` + itsOwn("b.mac") + ` AND ` + seenByOthers("b") + `)
		AND NOT EXISTS (SELECT 1 FROM gear_choices rc JOIN management_networks rw USING (org_id, management_network_id)
			WHERE rc.org_id = $1 AND rc.wanted = 'leave' AND (rc.mac = ANY (s.approved_macs) AND rc.chosen_at > s.address_approved_at
				OR rw.address_space_id = d.address_space_id AND rw.cidr >>= d.address AND (rc.about = host(d.address) OR rc.mac = ANY (s.approved_macs))))))`

// approvedThere is an SQL condition: eyes see an approved MAC address of the device d, with its row s of infrastructure_snmp, at its IPv4
// address, whichever device ingest files that with. If somebody else has the MAC address elsewhere, such as at an IPv6 address, and d hasn't
// answered since it turned up, it isn't d's for ingest. If d's login were kept back for that, it never could answer.
//
// It has to be the only one that was seen there since it turned up, and as with any binding, it's gone once two sweeps in a row have
// missed it. A day is far longer than it takes until ingest has settled whose it is.
var approvedThere = `EXISTS (SELECT 1 FROM (SELECT g.mac, min(g.seen_at) AS since, max(g.seen_at) AS last FROM sightings g WHERE g.org_id = $1 AND g.address_space_id = d.address_space_id AND g.ip = d.address
		AND g.seen_at > now() - interval '1 day' AND g.mac = ANY (s.approved_macs) GROUP BY g.mac) t
	WHERE NOT EXISTS (SELECT 1 FROM sightings o WHERE o.org_id = $1 AND o.address_space_id = d.address_space_id AND o.ip = d.address AND o.seen_at >= t.since AND o.mac <> t.mac)
		AND NOT ` + missedSince("d.address_space_id", "d.address", "t.last") + `)`

// gone is an SQL condition: sweeps have missed the device d since anybody else saw it at its address. Its binding can still be open: if d has
// contradicted an eye before, its own word stands against that one for two hours. That's enough for the inventory, and not for a login.
var gone = `EXISTS (SELECT 1 ` + bound + ` AND b.mac IS NOT NULL AND ` + missedSince("d.address_space_id", "d.address",
	`(SELECT max((src ->> 'last')::timestamptz) FROM jsonb_array_elements(b.sources) src WHERE src ->> 'method' <> 'snmp_addresses')`) + `)`

// missedSince is an SQL condition: the eyes in the network of an IPv4 address have each swept it twice since a time. One that has never seen
// a device there, because their ports are kept apart, doesn't make it gone for the others. Without any eye in there, nobody has missed it.
func missedSince(space, ip, since string) string {
	return `coalesce((SELECT bool_and((SELECT count(*) FROM arp_sweeps w WHERE w.org_id = $1 AND w.range_id = r.range_id AND w.address_space_id = r.address_space_id AND w.cidr >>= ` + ip + `
				AND NOT (` + ip + ` <<= ANY (w.skipped)) AND w.started_at > ` + since + `) >= 2)
			FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = ` + space + ` AND r.kind = 'attached' AND r.cidr >>= ` + ip + `), false)`
}

// swept is an SQL condition: an eye that's in the network of an IPv4 address has finished a sweep there. Before that, it says nothing that
// nobody has seen who has the address.
func swept(space, ip string) string {
	return `(family(` + ip + `) = 4 AND EXISTS (SELECT 1 FROM ranges r JOIN arp_sweeps w ON w.org_id = r.org_id AND w.range_id = r.range_id AND w.address_space_id = r.address_space_id
			WHERE r.org_id = $1 AND r.address_space_id = ` + space + ` AND r.kind = 'attached' AND r.cidr >>= ` + ip + ` AND w.cidr >>= ` + ip + ` AND NOT (` + ip + ` <<= ANY (w.skipped))))`
}

// itsOwn is an SQL condition: a MAC address is of one of the ports or interfaces that the device d lists.
func itsOwn(mac string) string {
	return `EXISTS (SELECT 1 FROM infrastructure_interfaces oi WHERE oi.org_id = d.org_id AND oi.infrastructure_device_id = d.infrastructure_device_id AND oi.mac = ` + mac + `)`
}

// bound are the open bindings b of the address of the device d, apart from what only the device itself says.
var bound = `FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND ` + seenByOthers("b")

// tookV3 is an SQL expression: whether a device has ever answered with a signature, under any record that it has or had. It's
// known by the record, by the device in the inventory, and by the MAC addresses of its ports. A first look counts too, whatever
// became of it.
func tookV3(record, device, macs string) string {
	// Each of them is found by an index. With OR in one condition, all devices would be gone through each time.
	signed := func(which string) string {
		return `EXISTS (SELECT 1 FROM infrastructure_hardware o JOIN infrastructure_devices g USING (org_id, infrastructure_device_id) WHERE o.org_id = $1 AND o.engine_id IS NOT NULL AND ` + which + `)`
	}
	return signed(`g.infrastructure_device_id = `+record) + ` OR ` + signed(`g.same_as = `+record) + ` OR ` + signed(`g.device_id = `+device) + `
		OR cardinality(` + macs + `) > 0 AND ` + signed(`o.port_macs && `+macs) + `
		OR EXISTS (SELECT 1 FROM gear_tries q WHERE q.org_id = $1 AND q.answered_at IS NOT NULL AND (q.mac = ANY (` + macs + `) OR q.port_macs && ` + macs + `))`
}

// signedThere is an SQL condition: something whose MAC address nobody has seen has signed at an address, at a first look.
func signedThere(space, ip string) string {
	return `EXISTS (SELECT 1 FROM gear_tries q WHERE q.org_id = $1 AND q.address_space_id = ` + space + ` AND q.ip = ` + ip + ` AND q.mac IS NULL AND q.answered_at IS NOT NULL)`
}

// ExcludesOnly is an SQL condition: the exclusion x is of just this one address, for SQL expressions of its address space
// and of itself. $1 is the organization. Somebody who excludes a whole network means whoever is in it, and not a router
// that has an address there. Somebody who excludes one address means the device that has it.
func ExcludesOnly(x, space, ip string) string {
	return x + `.org_id = $1 AND (` + x + `.address_space_id IS NULL OR ` + x + `.address_space_id = ` + space + `) AND ` + x + `.cidr = host(` + ip + `)::cidr`
}

// inNetwork has the columns that say whether an address is in a management network, and whether that names a login and an
// eye, for SQL expressions of each. $1 is the organization. An address is in one network at most.
func inNetwork(space, ip, eye, login string) string {
	in := `management_networks w WHERE w.org_id = $1 AND w.address_space_id = ` + space + ` AND w.cidr >>= ` + ip
	return `
		EXISTS (SELECT 1 FROM ` + in + `) AS in_network,
		EXISTS (SELECT 1 FROM ` + in + ` AND EXISTS (SELECT 1 FROM management_network_logins l WHERE l.org_id = $1 AND l.management_network_id = w.management_network_id AND l.login_id = ` + login + `)) AS has_login,
		EXISTS (SELECT 1 FROM ` + in + ` AND EXISTS (SELECT 1 FROM management_network_eyes y WHERE y.org_id = $1 AND y.management_network_id = w.management_network_id AND y.eye_id = ` + eye + `)) AS has_eye`
}

// aboutAddress has the columns that say what speaks against an address, for SQL expressions of its address space and of
// itself: excluded, contested, contested_silent, unsettled, virtual and our_own. $1 is the organization.
// The expressions mustn't use the names a, b, c, e, n, r, sw or x, which are taken in here.
func aboutAddress(space, ip string) string {
	return aboutAddressHeld(space, ip, silentContested(space, ip))
}

// aboutAddressDest returns the scan destinations for aboutAddress and aboutAddressHeld, in the exact column order they
// produce. Every query that embeds either helper uses this so a new column can't be missed.
func aboutAddressDest(a *Asked) []any {
	return []any{&a.Excluded, &a.Contested, &a.ContestedSilent, &a.Unsettled, &a.Virtual, &a.OurOwn}
}

// aboutAddressHeld is the same with another condition for contested_silent, which can also go by when a login was held back.
func aboutAddressHeld(space, ip, silent string) string {
	here := `n.org_id = $1 AND n.address_space_id = ` + space + ` AND n.ip = ` + ip
	return `
		EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = $1 AND (x.address_space_id IS NULL OR x.address_space_id = ` + space + `) AND x.cidr >>= ` + ip + `) AS excluded,
		` + activeContested(space, ip) + ` AS contested,
		` + silent + ` AS contested_silent,
		-- Something answers there, and nobody knows its MAC address yet. If the device says that it's its own, that's settled.
		EXISTS (SELECT 1 FROM addresses n WHERE ` + here + ` AND n.claim_since IS NOT NULL AND n.router_device_id IS NULL
			-- An eye has seen the MAC address there, and it's one of gear that's known. Ingest makes no device of that.
			AND NOT EXISTS (SELECT 1 FROM interface_sightings ks JOIN infrastructure_interfaces ki ON ki.org_id = $1 AND ki.mac = ks.mac JOIN infrastructure_devices kd ON kd.org_id = $1 AND kd.infrastructure_device_id = ki.infrastructure_device_id
				WHERE ks.org_id = $1 AND ks.address_space_id = ` + space + ` AND ks.ip = ` + ip + ` AND kd.out_of_service_at IS NULL AND ks.last_at >= n.claim_since - interval '1 hour')) AS unsettled,
		EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = ` + space + ` AND b.ip = ` + ip + ` AND b.closed_at IS NULL AND b.device_id IS NULL AND b.mac IS NOT NULL) AS virtual,
		-- An interface that leads to containers has an address that's on many hosts at once, and on no network. An eye
		-- can only say this about the networks that it looks at, or a stolen one could have all gear left alone.
		EXISTS (SELECT 1 FROM eye_addresses a JOIN eyes e USING (org_id, eye_id) WHERE a.org_id = $1 AND a.ip = ` + ip + ` AND a.up AND NOT a.containers
			AND ` + space + ` = coalesce((SELECT r.address_space_id FROM ranges r WHERE r.org_id = $1 AND r.eye_id = a.eye_id AND r.interface = a.interface ORDER BY r.range_id LIMIT 1), e.routed_address_space_id)
			AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = a.eye_id AND r.address_space_id = ` + space + ` AND r.cidr >>= a.ip)) AS our_own`
}

// endedSilently reports whether ARP coverage for (space, ip) ended only because its eye went silent
// (matching whenClause), and the latest 3 ARP sweeps since have not seen the address settled on at
// most one device.
func endedSilently(space, ip, whenClause string) string {
	return `EXISTS (SELECT 1 FROM arp_coverage c WHERE c.org_id = $1 AND c.address_space_id = ` + space + ` AND c.cidr >>= ` + ip + `
		AND NOT (` + ip + ` <<= ANY (c.skipped)) AND c.ended_silent AND ` + whenClause + `
		AND NOT EXISTS (SELECT 1 FROM (
			SELECT count(*) AS n, min(last3.started_at) AS since, max(last3.finished_at) AS until
			FROM (
				SELECT sw.started_at, sw.finished_at FROM arp_sweeps sw
				WHERE sw.org_id = $1 AND sw.address_space_id = ` + space + `
					AND sw.cidr >>= ` + ip + ` AND NOT (` + ip + ` <<= ANY (sw.skipped))
					AND sw.started_at > c.covered_until
				ORDER BY sw.started_at DESC, sw.snapshot_id DESC LIMIT 3
			) last3
		) span
		WHERE span.n >= 3 AND span.since > now() - interval '14 days'
			AND (SELECT count(DISTINCT coalesce(
				(SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = sg.mac AND m.address_space_id IN ('', ` + space + `) ORDER BY m.address_space_id DESC LIMIT 1),
				sg.mac::text))
			FROM sightings sg
			WHERE sg.org_id = $1 AND sg.address_space_id = ` + space + ` AND sg.ip = ` + ip + `
				AND sg.seen_at >= span.since AND sg.seen_at <= span.until) <= 1))`
}

// activeContested reports whether several devices actively claim the address right now.
func activeContested(space, ip string) string {
	return `(EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = ` + space + ` AND b.ip = ` + ip + ` AND b.closed_at IS NULL AND b.contested)
			OR EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = ` + space + ` AND n.ip = ` + ip + ` AND n.contest_until = 'infinity'))`
}

// silentContested reports whether a contest's sweeping eye went silent and fewer than 3 sweeps have
// seen the address settled since.
func silentContested(space, ip string) string {
	return `EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = ` + space + ` AND n.ip = ` + ip + `
			AND n.contest_until IS NOT NULL AND n.contest_until <> 'infinity' AND ` + endedSilently(space, ip, "c.covered_until = n.contest_until") + `)`
}

// contested is an SQL expression: whether several have an address, and nobody knows which of them does,
// including a contest whose sweeping eye only went silent and has not been seen settled by 3 sweeps since.
func contested(space, ip string) string {
	return `(` + activeContested(space, ip) + ` OR ` + silentContested(space, ip) + `)`
}

// Facts returns what there is to know about each device that an eye reads, or that any eye does if eyeID is empty.
func Facts(ctx context.Context, q db.Querier, orgID, eyeID string) ([]Device, error) {
	return readFacts(ctx, q, orgID, eyeID, factsSQL)
}

func readFacts(ctx context.Context, q db.Querier, orgID, eyeID, query string, more ...any) ([]Device, error) {
	rows, _ := q.Query(ctx, query+` ORDER BY d.infrastructure_device_id COLLATE "C"`, append([]any{orgID, eyeID}, more...)...)
	var all []Device
	var version, encryption, oldEncryption string
	var old *string // the version of the one that worked last, while that's being changed
	var approvedMACs, ownMACs []net.HardwareAddr
	var pressedAddress, pressedAttached, ownMAC, named, attachedSpace, attachedPoller, byNetwork, inNetwork, silent, stillRead, approvedSeen, isSwept, isGone bool
	var network Network
	var currentMAC net.HardwareAddr
	var a Device
	if _, err := pgx.ForEachRow(rows, slices.Concat(
		[]any{&a.ID, &a.Eye, &a.Withheld, &a.Port, &version, &encryption, &old, &oldEncryption, &a.NextWithheld, &a.EyeLetIn, &a.EyeSaysWhere, &silent},
		aboutAddressDest(&a.Asked),
		[]any{&a.ContestHeld, &a.Last, &a.Engine, &a.Told.Engine, &a.Told.MACs, &approvedMACs, &a.Told.Tied, &a.Told.Own, &a.Asks, &ownMACs, &pressedAddress, &pressedAttached, &a.PressOver, &a.OtherHardware, &a.NoGear, &named, &attachedSpace, &attachedPoller, &currentMAC, &ownMAC, &stillRead, &approvedSeen, &isSwept, &isGone, &a.ApprovedPair, &a.TookV3, &a.ExcludedOther, &a.LeftAlone, &a.Deleted, &a.OldLogin, &byNetwork, &inNetwork, &network.HasLogin, &network.HasEye},
	), func() error {
		a.ByHand, a.Network = !byNetwork, nil
		// It was let in because something strong said that it's gear, or somebody pressed for it. That holds while it's in
		// service, also when its engine has to be learnt again, because the login was changed.
		a.Marked = byNetwork
		if byNetwork && inNetwork {
			n := network
			a.Network = &n
		}
		switch {
		case old == nil:
			a.Login, a.Next = versionOf(version, encryption), nil
		default:
			to := versionOf(version, encryption)
			a.Login, a.Next = versionOf(*old, oldEncryption), &to
		}
		a.Proven = a.Engine != nil && a.Login != V2C // a community string proves nothing
		if attachedPoller && len(approvedMACs) > 0 {
			a.MACs = slices.Clone(approvedMACs)
		} else {
			a.MACs = nil
		}
		if a.OwnMACs = nil; a.Asks && (a.Login != V2C || a.Next != nil && *a.Next != V2C) {
			a.OwnMACs = ownOrApproved(ownMACs, approvedMACs)
		}
		a.Strange = len(approvedMACs) > 0 && !slices.ContainsFunc(approvedMACs, func(m net.HardwareAddr) bool { return bytes.Equal(m, currentMAC) })
		a.ApprovedPair = a.ApprovedPair && attachedPoller
		a.NoApprovedMAC = a.Login == V2C && (attachedSpace || byNetwork && len(currentMAC) > 0 && !ownMAC) && len(approvedMACs) == 0
		// The press for SNMPv2c is for a MAC address, and that's what it's written down as. Only where nobody sees those,
		// it's for the address, and if somebody sees one there later, that has to be approved.
		// One for an eye that checks who's there isn't for one that can't.
		a.Pressed = byNetwork && a.Login == V2C && (!pressedAttached || attachedPoller) && (len(approvedMACs) > 0 || pressedAddress && !a.PressOver && !attachedSpace && (len(currentMAC) == 0 || ownMAC))
		a.MACNotSeen = byNetwork && a.Login == V2C && len(approvedMACs) > 0 && !attachedSpace && len(currentMAC) == 0 && !stillRead
		a.OtherMAC = a.Login == V2C && (attachedSpace || byNetwork) && len(approvedMACs) > 0 && len(currentMAC) > 0 && !slices.ContainsFunc(approvedMACs, func(m net.HardwareAddr) bool {
			return bytes.Equal(m, currentMAC)
		})
		a.NotSeenNow = a.Login == V2C && isSwept && !attachedPoller && len(approvedMACs) > 0 && (len(currentMAC) == 0 || isGone) && !approvedSeen
		// Somebody vouches for who has the address if the eye asks for the MAC address itself, or if somebody has named an approved one there lately.
		a.AddressOver = byNetwork && silent && !a.NoApprovedMAC && (len(approvedMACs) == 0 || !attachedPoller && (!named || a.OtherMAC))
		all = append(all, a)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("mayuse: reading what speaks for the logins of eye %s: %w", eyeID, err)
	}
	return all, nil
}

// maxOwnMACs is how many MAC addresses an eye is told that a device has.
const maxOwnMACs = 8

// ownOrApproved returns those that count as a device's own, in order. What somebody has approved comes first.
func ownOrApproved(own, approved []net.HardwareAddr) []net.HardwareAddr {
	var all []net.HardwareAddr
	for _, m := range slices.Concat(approved, own) {
		if len(all) < maxOwnMACs && len(m) == 6 && !slices.ContainsFunc(all, func(o net.HardwareAddr) bool { return bytes.Equal(m, o) }) {
			all = append(all, slices.Clone(m))
		}
	}
	slices.SortFunc(all, func(a, b net.HardwareAddr) int { return bytes.Compare(a, b) })
	return all
}

// OldInUse is an SQL condition: the login of a device in infrastructure_snmp is being changed, and it's still read with the one
// that worked last. SNMPv3 and a community string never go out next to each other. A version that doesn't know of changes can
// have written such a string next to it, and then only that counts.
func OldInUse(s string) string {
	return `(` + s + `.old_credentials IS NOT NULL AND NOT (` + s + `.old_version = 'v3' AND ` + s + `.version <> 'v3'))`
}

// VersionInUse is an SQL expression: the version of the login that a device in infrastructure_snmp is read with now. While its
// login is being changed, that's the one that worked last, and version is already that of the new one.
func VersionInUse(s string) string {
	return `CASE WHEN ` + OldInUse(s) + ` THEN ` + s + `.old_version ELSE ` + s + `.version END`
}

func versionOf(version, encryption string) Version {
	switch {
	case version != "v3":
		return V2C
	case encryption == "none" || encryption == "":
		return V3Open
	}
	return V3
}

// Seen is what's known about who has an address, for a press.
type Seen struct {
	// MAC is the one that has it without dispute, or nil.
	MAC net.HardwareAddr
	// TookV3 is whether that device has ever answered with a signature.
	TookV3 bool
	// AnswersV3 is whether something at the address has answered the question that SNMPv3 begins with, in the last 30 days.
	// Nobody has signed that, and some devices that only have SNMPv2c answer it too.
	AnswersV3 bool
	// Attached is whether an eye is in the network of the address, and so sees who has it.
	Attached bool
}

// WhoIsAt returns who has each of some addresses in an address space.
func WhoIsAt(ctx context.Context, q db.Querier, orgID, space string, ips []netip.Addr) (map[netip.Addr]Seen, error) {
	rows, _ := q.Query(ctx, `SELECT wanted.ip, b.mac, coalesce(`+tookV3("NULL", "b.device_id", "array_remove(ARRAY[b.mac], NULL)")+` OR `+signedThere("$2", "wanted.ip")+`, false),
			EXISTS (SELECT 1 FROM engine_answers a WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = wanted.ip),
			EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = $2 AND r.kind = 'attached' AND r.cidr >>= wanted.ip)
		FROM unnest($3::inet[]) wanted (ip) LEFT JOIN LATERAL (SELECT b.mac, b.device_id FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = wanted.ip
			AND b.closed_at IS NULL AND NOT b.contested
			-- What only the device itself says doesn't count, as in factsSQL.
			AND `+seenByOthers("b")+` ORDER BY b.mac IS NULL LIMIT 1) b ON true`, orgID, space, ips)
	all := map[netip.Addr]Seen{}
	var ip netip.Addr
	var s Seen
	if _, err := pgx.ForEachRow(rows, []any{&ip, &s.MAC, &s.TookV3, &s.AnswersV3, &s.Attached}, func() error {
		all[ip.Unmap()] = s
		return nil
	}); err != nil {
		return nil, fmt.Errorf("mayuse: reading who has some addresses: %w", err)
	}
	return all, nil
}

// AtAddresses returns what speaks against each of some addresses in an address space. The rest of what May asks about is
// left for the caller, so without that, everything is refused.
func AtAddresses(ctx context.Context, q db.Querier, orgID, space string, ips []netip.Addr) (map[netip.Addr]Asked, error) {
	rows, _ := q.Query(ctx, `SELECT wanted.ip, `+aboutAddress("$2::text", "wanted.ip")+` FROM unnest($3::inet[]) wanted (ip)`, orgID, space, ips)
	all := map[netip.Addr]Asked{}
	var ip netip.Addr
	var a Asked
	if _, err := pgx.ForEachRow(rows, slices.Concat([]any{&ip}, aboutAddressDest(&a)), func() error {
		all[ip.Unmap()] = a
		return nil
	}); err != nil {
		return nil, fmt.Errorf("mayuse: reading what speaks against some addresses: %w", err)
	}
	return all, nil
}

// contestedSwitch is an SQL expression for a row joined with infrastructure_snmp AS s:
// contested(space, ip), or the switch's login was already withheld for a contest whose sweeping eye
// only went silent and has not been seen settled by 3 sweeps since (even if addresses.contest_until
// has aged out past Horizon).
func contestedSwitch(space, ip string) string {
	return `(` + contested(space, ip) + ` OR (s.contest_held_at IS NOT NULL AND ` + endedSilently(space, ip, "c.covered_until >= s.contest_held_at") + `))`
}

// InContest reports whether one of some devices is among those that say they have the address of a device that an eye
// reads with a stored login, while nobody knows which of them does. That can keep the login back. If two of those become
// one device, the contest is over, and the login goes to whoever answers there.
func InContest(ctx context.Context, q db.Querier, orgID string, devices ...string) (is bool, err error) {
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices d
		JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND `+contestedSwitch("d.address_space_id", "d.address")+` AND (d.device_id = ANY ($2)
			OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.device_id = ANY ($2))
			OR EXISTS (SELECT 1 FROM addresses n, jsonb_array_elements(n.contests) c, device_macs m WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address
				AND m.org_id = $1 AND m.address_space_id IN ('', d.address_space_id) AND m.device_id = ANY ($2) AND c -> 'macs' ? m.mac::text)))
		OR EXISTS (SELECT 1 FROM single_approvals a
		WHERE a.org_id = $1 AND NOT a.auth_failed AND `+contested("a.address_space_id", "a.ip")+` AND (a.device_id = ANY ($2)
			OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.device_id = ANY ($2))
			OR EXISTS (SELECT 1 FROM addresses n, jsonb_array_elements(n.contests) c, device_macs m WHERE n.org_id = $1 AND n.address_space_id = a.address_space_id AND n.ip = a.ip
				AND m.org_id = $1 AND m.address_space_id IN ('', a.address_space_id) AND m.device_id = ANY ($2) AND c -> 'macs' ? m.mac::text)))`, orgID, devices).Scan(&is); err != nil {
		return false, fmt.Errorf("mayuse: looking who has the addresses of what's read: %w", err)
	}
	return is, nil
}

// ContestedIn reports whether there's a device in a network whose address several have, and which an eye reads with a
// stored login, other than the eye except.
func ContestedIn(ctx context.Context, q db.Querier, orgID, space string, n netip.Prefix, except string) (is bool, err error) {
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND d.poller_eye_id <> $4 AND d.address_space_id = $2 AND d.address <<= $3::cidr AND `+contestedSwitch("d.address_space_id", "d.address")+`)
		OR EXISTS (SELECT 1 FROM single_approvals a
		WHERE a.org_id = $1 AND NOT a.auth_failed AND a.eye_id <> $4 AND a.address_space_id = $2 AND a.ip <<= $3::cidr AND `+contested("a.address_space_id", "a.ip")+`)`, orgID, space, n, except).Scan(&is); err != nil {
		return false, fmt.Errorf("mayuse: looking for devices in %v whose address several have: %w", n, err)
	}
	return is, nil
}

// SingleDevice is an explicitly approved printer, UPS, or storage box with the facts May asks about.
type SingleDevice struct {
	DeviceID   string
	Generation string
	Eye        string
	Space      string
	IP         netip.Addr
	Port       uint32
	LoginID    string
	Kind       int32
	AuthFailed bool
	Asked
	Withheld Reason
	Engine   []byte
	MAC      net.HardwareAddr
	Told     Only
}

// Only returns the pinned v3 engine ID (always enforced once pinned) or the v2c OnlyMac (on
// attached IPv4 networks where the eye can WhoHas).
func (d SingleDevice) Only() Only {
	if d.AuthFailed || May(d.Asked) != Yes {
		return Only{}
	}
	if d.Login != V2C {
		return Only{Engine: d.Engine}
	}
	if len(d.MAC) == 0 {
		return Only{}
	}
	return Only{MACs: []net.HardwareAddr{d.MAC}}
}

var singleFactsSQL = `
	SELECT sa.device_id, sa.generation, sa.eye_id, sa.address_space_id, sa.ip, sa.port, sa.login_id, sa.kind, sa.auth_failed,
		sa.withheld, l.version, l.priv_protocol,
		EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = sa.eye_id AND k.revoked_at IS NULL AND k.approved) AS let_in,
		EXISTS (SELECT 1 FROM eye_addresses ea WHERE ea.org_id = $1 AND ea.eye_id = sa.eye_id) AS says_where,
		` + aboutAddress("sa.address_space_id", "sa.ip") + `,
		sa.engine_id, sa.told_engine, sa.told_mac, sa.restored_at IS NOT NULL,
		CASE WHEN sa.check_mac THEN sa.approved_mac END AS mac, sa.approved_mac,
		(family(sa.ip) = 4 AND EXISTS (SELECT 1 FROM ranges r
			WHERE r.org_id = $1 AND r.address_space_id = sa.address_space_id AND r.kind = 'attached' AND r.cidr >>= sa.ip)) AS attached_space,
		(family(sa.ip) = 4 AND EXISTS (SELECT 1 FROM ranges r
			WHERE r.org_id = $1 AND r.eye_id = sa.eye_id AND r.address_space_id = sa.address_space_id AND r.kind = 'attached' AND r.cidr >>= sa.ip)) AS attached_poller,
		(SELECT b.mac FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = sa.address_space_id AND b.ip = sa.ip
			AND b.closed_at IS NULL AND NOT b.contested AND family(b.ip) = 4 AND b.mac IS NOT NULL
			AND NOT (jsonb_array_length(b.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) src WHERE src ->> 'method' <> 'snmp_addresses'))
			LIMIT 1) AS current_mac,
		` + swept("sa.address_space_id", "sa.ip") + ` AS swept
	FROM single_approvals sa
	JOIN single_snmp_logins l ON l.org_id = sa.org_id AND l.login_id = sa.login_id
	WHERE sa.org_id = $1 AND ($2 = '' OR sa.eye_id = $2)
	ORDER BY sa.device_id COLLATE "C"`

// SingleFacts returns eligibility facts for each approved single device on eyeID (or all eyes if empty).
//
// AddressOver isn't among them, as for gear that was set by hand: if a device with SNMPv2c is taken away and nobody sees who has its
// address, because there's a router in between, its community string goes on being sent there until an eye sees somebody else there.
// Whoever approves one reads that before. To end it after a week without an answer, somebody would have to note on which days it was asked,
// as noteUnanswered does for gear.
func SingleFacts(ctx context.Context, q db.Querier, orgID, eyeID string) ([]SingleDevice, error) {
	rows, _ := q.Query(ctx, singleFactsSQL, orgID, eyeID)
	var all []SingleDevice
	var version, encryption string
	var toldMAC, approvedMAC, currentMAC net.HardwareAddr
	var attachedSpace, attachedPoller, isSwept bool
	var a SingleDevice
	if _, err := pgx.ForEachRow(rows, slices.Concat(
		[]any{
			&a.DeviceID, &a.Generation, &a.Eye, &a.Space, &a.IP, &a.Port, &a.LoginID, &a.Kind, &a.AuthFailed,
			&a.Withheld, &version, &encryption, &a.EyeLetIn, &a.EyeSaysWhere,
		},
		aboutAddressDest(&a.Asked),
		[]any{&a.Engine, &a.Told.Engine, &toldMAC, &a.Restored, &a.MAC, &approvedMAC, &attachedSpace, &attachedPoller, &currentMAC, &isSwept},
	), func() error {
		a.IP = a.IP.Unmap()
		a.ByHand = true
		a.Asked.Port = int(a.Port)
		if len(toldMAC) > 0 {
			a.Told.MACs = []net.HardwareAddr{slices.Clone(toldMAC)}
		} else {
			a.Told.MACs = nil
		}
		switch {
		case version != "v3":
			a.Login = V2C
		case encryption == "none" || encryption == "":
			a.Login = V3Open
		default:
			a.Login = V3
		}
		a.Proven = len(a.Engine) > 0 && a.Login != V2C
		a.TookV3 = len(a.Engine) > 0
		a.NoApprovedMAC = a.Login == V2C && attachedSpace && len(approvedMAC) == 0
		a.OtherMAC = a.Login == V2C && attachedSpace && len(approvedMAC) > 0 && len(currentMAC) > 0 && !bytes.Equal(approvedMAC, currentMAC)
		a.NotSeenNow = a.Login == V2C && isSwept && !attachedPoller && len(approvedMAC) > 0 && len(currentMAC) == 0
		all = append(all, a)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("mayuse: reading single-device approval facts for eye %s: %w", eyeID, err)
	}
	return all, nil
}
