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
	// Strange says that its own login has to stay with the engine that has signed: MAC addresses were approved for the
	// device, and nobody sees one of them at its address. So another engine there is another device until somebody says
	// otherwise. A network's login is for whatever gear is there, so it doesn't matter for that.
	Strange bool
	// Told is what the eye's newest config says about that.
	Told Only
	// ContestHeld reports whether infrastructure_snmp.contest_held_at is currently recorded.
	ContestHeld bool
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
	return bytes.Equal(o.Engine, other.Engine) && slices.EqualFunc(o.MACs, other.MACs, func(a, b net.HardwareAddr) bool {
		return bytes.Equal(a, b)
	})
}

// Only returns who may have the device's login. While two have its address, that's the engine that has signed there: it's
// why the login may go out at all. Otherwise it's whichever engine there is, because access points can make up another one
// whenever they start. A community string can be read by whoever gets it, so an eye that can ask who has the address does
// so each time against the approved MACs.
func (d Device) Only() Only {
	switch {
	case May(d.Asked) != Yes:
		return Only{}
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
	SELECT d.infrastructure_device_id, d.poller_eye_id, s.withheld, s.port, s.version, s.priv_protocol,
		EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = d.poller_eye_id AND k.revoked_at IS NULL AND k.approved) AS let_in,
		EXISTS (SELECT 1 FROM eye_addresses a WHERE a.org_id = $1 AND a.eye_id = d.poller_eye_id) AS says_where,
		` + aboutAddressHeld("d.address_space_id", "d.address", endedSilently("d.address_space_id", "d.address", `((s.contest_held_at IS NOT NULL AND c.covered_until >= s.contest_held_at)
			OR EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address
				AND n.contest_until IS NOT NULL AND n.contest_until <> 'infinity' AND c.covered_until = n.contest_until))`)) + `,
		s.contest_held_at IS NOT NULL AS contest_held,
		s.engine_id, s.told_engine, s.told_macs, s.approved_macs,
		-- Attached IPv4 ranges come from configured ranges, never from volatile eye_addresses, so a re-enrolled
		-- eye before its first heartbeat or a link flap never strips OnlyMacs from the config.
		(family(d.address) = 4 AND EXISTS (SELECT 1 FROM ranges r
			WHERE r.org_id = $1 AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)) AS attached_space,
		(family(d.address) = 4 AND EXISTS (SELECT 1 FROM ranges r
			WHERE r.org_id = $1 AND r.eye_id = d.poller_eye_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)) AS attached_poller,
		-- OtherMAC goes by the address space's bindings regardless of what the polling eye says of itself,
		-- ignoring bindings whose only source is the switch's own word (snmp_addresses).
		` + CurrentMAC("$1", "d.address_space_id", "d.address") + ` AS current_mac,
		-- Failover pair: every MAC in the active contest (in addresses.contests and any open binding) is in approved_macs.
		(s.version <> 'v3' AND cardinality(s.approved_macs) >= 2 AND EXISTS (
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
		EXISTS (SELECT 1 FROM infrastructure_hardware o WHERE o.org_id = $1 AND o.infrastructure_device_id = d.infrastructure_device_id AND o.engine_id IS NOT NULL) AS took_v3,
		d.by_network AND EXISTS (SELECT 1 FROM infrastructure_addresses ia JOIN exclusions x ON ` + ExcludesOnly("x", "ia.address_space_id", "ia.ip") + ` WHERE ia.org_id = $1 AND ia.infrastructure_device_id = d.infrastructure_device_id AND ia.ip <> d.address
			AND NOT EXISTS (SELECT 1 FROM gear_choices g JOIN management_networks w USING (org_id, management_network_id) WHERE g.org_id = $1 AND g.wanted = 'read' AND w.address_space_id = d.address_space_id AND g.ip = d.address AND ia.ip = ANY (g.despite))) AS excluded_other,
		d.by_network, ` + inNetwork("d.address_space_id", "d.address", "d.poller_eye_id", "CASE WHEN s.login_copy = s.credentials THEN s.login_id END") + `
	FROM infrastructure_devices d
	JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
	WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND ($2 = '' OR d.poller_eye_id = $2) ORDER BY d.infrastructure_device_id COLLATE "C"`

// CurrentMAC is an SQL expression: the MAC address that has an IPv4 address, for SQL expressions of the organization, of its
// address space and of itself. NULL if nobody has seen one, or several have it. What only a switch says of itself doesn't count.
func CurrentMAC(org, space, ip string) string {
	return `(SELECT b.mac FROM bindings b WHERE b.org_id = ` + org + ` AND b.address_space_id = ` + space + ` AND b.ip = ` + ip + `
			AND b.closed_at IS NULL AND NOT b.contested AND family(b.ip) = 4 AND b.mac IS NOT NULL
			AND NOT (jsonb_array_length(b.sources) > 0 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) src WHERE src ->> 'method' <> 'snmp_addresses'))
			LIMIT 1)`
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
// itself: excluded, contested, unsettled, virtual and our_own. $1 is the organization.
// The expressions mustn't use the names a, b, c, e, n, r, sw or x, which are taken in here.
func aboutAddress(space, ip string) string {
	return aboutAddressHeld(space, ip, silentContested(space, ip))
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
	rows, _ := q.Query(ctx, factsSQL, orgID, eyeID)
	var all []Device
	var version, encryption string
	var approvedMACs []net.HardwareAddr
	var attachedSpace, attachedPoller, byNetwork, inNetwork bool
	var network Network
	var currentMAC net.HardwareAddr
	var a Device
	if _, err := pgx.ForEachRow(rows, []any{
		&a.ID, &a.Eye, &a.Withheld, &a.Port, &version, &encryption, &a.EyeLetIn, &a.EyeSaysWhere, &a.Excluded, &a.Contested, &a.ContestedSilent, &a.Unsettled, &a.Virtual, &a.OurOwn, &a.ContestHeld, &a.Engine, &a.Told.Engine, &a.Told.MACs, &approvedMACs, &attachedSpace, &attachedPoller, &currentMAC, &a.ApprovedPair, &a.TookV3, &a.ExcludedOther, &byNetwork, &inNetwork, &network.HasLogin, &network.HasEye,
	}, func() error {
		a.ByHand, a.Network = !byNetwork, nil
		// It was let in because something strong said that it's gear, or somebody pressed for it. That holds while it's in
		// service, also when its engine has to be learnt again, because the login was changed.
		a.Marked = byNetwork
		if byNetwork && inNetwork {
			n := network
			a.Network = &n
		}
		switch {
		case version != "v3":
			a.Login = V2C
		case encryption == "none" || encryption == "":
			a.Login = V3Open
		default:
			a.Login = V3
		}
		a.Proven = a.Engine != nil && a.Login != V2C // a community string proves nothing
		if attachedPoller && len(approvedMACs) > 0 {
			a.MACs = slices.Clone(approvedMACs)
		} else {
			a.MACs = nil
		}
		a.Strange = len(approvedMACs) > 0 && !slices.ContainsFunc(approvedMACs, func(m net.HardwareAddr) bool { return bytes.Equal(m, currentMAC) })
		a.ApprovedPair = a.ApprovedPair && attachedPoller
		a.NoApprovedMAC = a.Login == V2C && attachedSpace && len(approvedMACs) == 0
		a.OtherMAC = a.Login == V2C && attachedSpace && len(approvedMACs) > 0 && len(currentMAC) > 0 && !slices.ContainsFunc(approvedMACs, func(m net.HardwareAddr) bool {
			return bytes.Equal(m, currentMAC)
		})
		a.NotSeenNow = a.Login == V2C && attachedSpace && !attachedPoller && len(approvedMACs) > 0 && len(currentMAC) == 0
		all = append(all, a)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("mayuse: reading what speaks for the logins of eye %s: %w", eyeID, err)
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
	if _, err := pgx.ForEachRow(rows, []any{&ip, &a.Excluded, &a.Contested, &a.ContestedSilent, &a.Unsettled, &a.Virtual, &a.OurOwn}, func() error {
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
				AND m.org_id = $1 AND m.address_space_id IN ('', d.address_space_id) AND m.device_id = ANY ($2) AND c -> 'macs' ? m.mac::text)))`, orgID, devices).Scan(&is); err != nil {
		return false, fmt.Errorf("mayuse: looking who has the addresses of what's read: %w", err)
	}
	return is, nil
}

// ContestedIn reports whether there's a device in a network whose address several have, and which an eye reads with a
// stored login, other than the eye except.
func ContestedIn(ctx context.Context, q db.Querier, orgID, space string, n netip.Prefix, except string) (is bool, err error) {
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND d.poller_eye_id <> $4 AND d.address_space_id = $2 AND d.address <<= $3::cidr AND `+contestedSwitch("d.address_space_id", "d.address")+`)`, orgID, space, n, except).Scan(&is); err != nil {
		return false, fmt.Errorf("mayuse: looking for devices in %v whose address several have: %w", n, err)
	}
	return is, nil
}
