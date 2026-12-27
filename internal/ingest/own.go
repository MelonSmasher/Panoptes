package ingest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// What a polled device says of itself is only its word: its MACs, its addresses, its name, and who
// shares its LAGs. The identity engine judges the MACs (see identity.Poll), and claimAddresses the
// addresses. What they've refused is kept, to show it to people, but it mustn't count anywhere. So
// whoever wants to know which device a MAC or an address belongs to asks device_macs and addresses,
// and not infrastructure_interfaces or infrastructure_addresses.

// notItsOwn is true for a row i of infrastructure_interfaces whose MAC address is some other
// device's, polled or not. Without this, a switch that lists everybody's addresses would turn the
// ports that they're plugged into into ports that lead to it.
const notItsOwn = `(EXISTS (SELECT 1 FROM device_macs om WHERE om.org_id = i.org_id AND om.mac = i.mac)
	AND NOT EXISTS (SELECT 1 FROM device_macs om JOIN infrastructure_devices oi ON oi.org_id = om.org_id AND oi.device_id = om.device_id
		WHERE om.org_id = i.org_id AND om.mac = i.mac AND oi.infrastructure_device_id = i.infrastructure_device_id))`

// itsOwnAddress is true for a row a of infrastructure_addresses that's believed: the address record
// names the device d. Where a device is polled, it answers, so that one is its own in any case.
var itsOwnAddress = `(` + inventory.InService("d") + ` AND a.address_space_id = d.address_space_id AND a.ip = d.address OR EXISTS (SELECT 1 FROM addresses oa
	WHERE oa.org_id = a.org_id AND oa.address_space_id = a.address_space_id AND oa.ip = a.ip AND oa.router_device_id = d.device_id))`

// loadNotOwn reads which of a device's interfaces have the MACs of other devices, as they've been
// judged last. Before it's in the inventory, nobody has.
func (s *switches) loadNotOwn(ctx context.Context, p *polled) error {
	if p.ports == nil || p.Device == "" {
		return nil
	}
	rows, _ := s.Query(ctx, `SELECT DISTINCT i.mac FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND i.mac IS NOT NULL AND `+notItsOwn, s.org, p.ID)
	p.ports.NotOwn = map[identity.MAC]bool{}
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&mac}, func() error { p.ports.NotOwn[macOf(mac)] = true; return nil }); err != nil {
		return fmt.Errorf("ingest: looking for interfaces that aren't a device's own: %w", err)
	}
	return nil
}

// listedOrNamed are the addresses that polled devices say are their own: on their lists, or only in the names of their interfaces. The second
// are only good to understand what somebody has seen, and never to look for anybody.
const listedOrNamed = `SELECT org_id, infrastructure_device_id, address_space_id, ip, if_index FROM infrastructure_addresses
	UNION ALL SELECT org_id, infrastructure_device_id, address_space_id, ip, if_index FROM infrastructure_named_addresses`

// maybeOff is for how long the last host at an address may just be switched off.
const maybeOff = 30 * 24 * time.Hour

// aGateways is true for a row b of bindings that's about the address of a virtual gateway. That's the
// gateway's, whichever of its routers has it at the moment, and none of theirs.
const aGateways = `(b.device_id IS NULL AND b.mac IS NOT NULL)`

// anotherHas is true if some other host, or a virtual gateway, has the address i.ip, for a row i of
// infrastructure_addresses and its device d. That's also the last one that did, if it was only found
// gone: it may be off for the night. It hasn't got it any more once it has another address there. One whose MAC
// the device has where it's polled is the device itself, with a MAC that it doesn't list (see checkClaims). But a device
// can answer there with anybody's MAC. So whoever had the address long before that MAC was seen where the device is
// polled keeps it. $2 is the time.
const anotherHas = `EXISTS (SELECT 1 FROM bindings b LEFT JOIN devices h USING (org_id, device_id)
	WHERE b.org_id = $1 AND b.address_space_id = i.address_space_id AND b.ip = i.ip AND (h.kind = 'mac' OR ` + aGateways + `)
		AND NOT EXISTS (SELECT 1 FROM bindings o WHERE o.org_id = $1 AND o.address_space_id = d.address_space_id AND o.ip = d.address AND o.closed_at IS NULL AND o.device_id = d.device_id AND o.mac = b.mac
			AND b.opened_at >= (SELECT min(g.seen_at) FROM sightings g WHERE g.org_id = $1 AND g.address_space_id = d.address_space_id AND g.ip = d.address AND g.mac = b.mac)
				- 3 * greatest(interval '30 minutes', (SELECT max(c.sweep_interval) FROM arp_coverage c WHERE c.org_id = $1 AND c.address_space_id = d.address_space_id AND c.cidr >>= d.address AND c.covered_until IS NULL)))
		AND (b.closed_at IS NULL
		OR b.close_reason IN ('absent', 'unwatched') AND b.closed_at > $2::timestamptz - $3::interval
			AND NOT EXISTS (SELECT 1 FROM bindings n WHERE n.org_id = $1 AND n.device_id = h.device_id AND n.address_space_id = b.address_space_id AND family(n.ip) = family(b.ip) AND n.closed_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM bindings n WHERE n.org_id = $1 AND n.address_space_id = b.address_space_id AND n.ip = b.ip AND n.opened_at > b.closed_at AND n.device_id = d.device_id)))`

// The preview and the two writes share these eligibility and tie-breaking
// rules. The preview discounts ownership the first write will clear.
const clearOwner = `org_id = $1 AND router_device_id IS NOT NULL AND $2::timestamptz IS NOT NULL AND $3::interval IS NOT NULL
			AND NOT EXISTS (SELECT 1 FROM infrastructure_addresses i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
				WHERE i.org_id = $1 AND i.address_space_id = a.address_space_id AND i.ip = a.ip AND d.device_id = a.router_device_id AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_named_addresses i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
				WHERE i.org_id = $1 AND i.address_space_id = a.address_space_id AND i.ip = a.ip AND d.device_id = a.router_device_id AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM (` + foundItsOwn + `) i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
				WHERE i.address_space_id = a.address_space_id AND i.ip = a.ip AND d.device_id = a.router_device_id AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.address_space_id = a.address_space_id AND d.address = a.ip AND d.device_id = a.router_device_id AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL
				AND (NOT d.by_network OR NOT EXISTS (SELECT 1 FROM infrastructure_state t WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id AND t.addresses_at IS NOT NULL)))`

const chooseOwner = `SELECT DISTINCT ON (i.address_space_id COLLATE "C", i.ip) i.org_id, i.address_space_id, i.ip, d.device_id
			FROM (SELECT org_id, infrastructure_device_id, address_space_id, ip FROM infrastructure_addresses WHERE org_id = $1
				UNION ALL SELECT org_id, infrastructure_device_id, address_space_id, ip FROM (` + foundItsOwn + `) own
				UNION ALL SELECT d.org_id, d.infrastructure_device_id, d.address_space_id, d.address FROM infrastructure_devices d WHERE d.org_id = $1
					AND (NOT d.by_network OR NOT EXISTS (SELECT 1 FROM infrastructure_state t WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id AND t.addresses_at IS NOT NULL))) i
			JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
			WHERE i.org_id = $1 AND d.device_id IS NOT NULL AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL
				AND (i.address_space_id = d.address_space_id AND i.ip = d.address OR NOT ` + anotherHas + `)
				AND NOT EXISTS (SELECT 1 FROM addresses o WHERE o.org_id = $1 AND o.address_space_id = i.address_space_id AND o.ip = i.ip AND o.router_device_id IS NOT NULL`

const ownerOrder = `)
			ORDER BY i.address_space_id COLLATE "C", i.ip, (i.address_space_id = d.address_space_id AND i.ip = d.address) DESC, d.created_at, d.infrastructure_device_id COLLATE "C"`

// claimAddresses makes the address records name the device that has the address itself. If two
// say they have it, the first one keeps it. An address where an eye has seen it, and that has turned out to be its own, is as good as one that it lists (see foundItsOwn). Where a device is polled, it has the address also if its
// list can't be read, unless it's displaced (then something else is there) or found by a network
// and its list of addresses has been read (then takeAddresses kept the address only if it's the
// device's own, and left it out if a host may be forwarding SNMP to it). A virtual gateway's stays
// what it is. So does one that some other host has, apart from the address that a device is polled at:
// there, it answers. An address that only the name of an interface says is given to nobody here, but whoever was seen
// there with its own MAC keeps it (see checkClaims).
func claimAddresses(ctx context.Context, tx pgx.Tx, org string, now time.Time) error {
	for _, sql := range []string{
		`UPDATE addresses a SET router_device_id = NULL WHERE ` + clearOwner,
		`INSERT INTO addresses AS a (org_id, address_space_id, ip, router_device_id)
			` + chooseOwner + ownerOrder + `
			ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET router_device_id = EXCLUDED.router_device_id`,
	} {
		if _, err := tx.Exec(ctx, sql, org, now, maybeOff); err != nil {
			return fmt.Errorf("ingest: giving routers their addresses: %w", err)
		}
	}
	return nil
}

// atAround is true if a MAC that a condition selects from g was seen at an address of some space around the
// time o.at: in this batch, or by the log that contests go by, and as long before or after as those look
// (see identity.State.atHome, which has to come to the same result).
func atAround(space, ip, condition string) string {
	return `EXISTS (SELECT 1 FROM device_macs g WHERE g.org_id = $1 AND ` + condition + ` AND (
		EXISTS (SELECT 1 FROM seen x WHERE x.space = ` + space + ` AND x.ip = ` + ip + ` AND x.mac = g.mac)
		OR EXISTS (SELECT 1 FROM (SELECT 3 * greatest(interval '30 minutes', (SELECT max(c.sweep_interval) FROM arp_coverage c WHERE c.org_id = $1 AND c.address_space_id = ` + space + `
				AND c.cidr >>= ` + ip + ` AND c.covered_from <= o.at AND (c.covered_until IS NULL OR c.covered_until > o.at))) AS reach) w
			JOIN sightings s ON s.org_id = $1 AND s.address_space_id = ` + space + ` AND s.ip = ` + ip + ` AND s.mac = g.mac AND s.seen_at BETWEEN o.at - w.reach AND o.at + w.reach)))`
}

// checkClaims has what others see decide about addresses that a polled device lists. If they see some
// other host using one, it's that host's, also if it's the first time that anybody sees that host. If
// they see the device itself there, it's the device's, whoever had it last. If they see both, it stays the
// device's, and it's a contest. A virtual gateway's is never the device's.
//
// Some devices don't list the MACs of all their interfaces. One that answers where the device is polled
// is its own all the same, as long as none of those that it lists does too.
func (e *evidence) checkClaims(ctx context.Context, tx pgx.Tx) error {
	if len(e.net.devices) == 0 {
		return nil
	}
	var spaces, macs []string
	var ips []netip.Addr
	var virtual []bool
	var times []time.Time
	for _, o := range e.batch.Observations {
		if o.Method == identity.MethodSNMPAddresses || o.MAC.IsZero() || o.MAC[0]&1 != 0 || !o.IP.IsValid() {
			continue // it's the device's own word, or nobody's address
		}
		_, gateway := identity.ParseVirtualGateway(o.MAC)
		spaces, ips, macs, virtual = append(spaces, string(o.Space)), append(ips, o.IP), append(macs, o.MAC.String()), append(virtual, gateway)
		times = append(times, o.ObservedAt)
	}
	if len(ips) == 0 {
		return nil
	}
	const seen = `WITH seen AS MATERIALIZED (SELECT * FROM unnest($2::text[], $3::inet[], $4::macaddr[], $5::boolean[], $6::timestamptz[]) AS o (space, ip, mac, virtual, at)) `
	for _, sql := range []string{
		seen + `UPDATE addresses a SET router_device_id = NULL FROM seen o
			WHERE a.org_id = $1 AND a.address_space_id = o.space AND a.ip = o.ip AND a.router_device_id IS NOT NULL
				AND NOT EXISTS (SELECT 1 FROM device_macs m JOIN devices h USING (org_id, device_id) WHERE m.org_id = $1 AND m.mac = o.mac AND h.kind = 'infrastructure')
				AND (o.virtual OR NOT ` + atAround("a.address_space_id", "a.ip", "g.device_id = a.router_device_id") + `)
				AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.device_id = a.router_device_id AND ` + inventory.InService("d") + `
					AND (d.address_space_id = a.address_space_id AND d.address = a.ip
						OR NOT o.virtual AND (EXISTS (SELECT 1 FROM seen x WHERE x.space = d.address_space_id AND x.ip = d.address AND x.mac = o.mac)
								AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND b.mac = o.mac AND b.device_id <> d.device_id
									AND NOT EXISTS (SELECT 1 FROM infrastructure_state t WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id AND t.answered_at > b.opened_at))
							OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND b.mac = o.mac
								AND (b.device_id = d.device_id OR EXISTS (SELECT 1 FROM infrastructure_state t WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id AND t.answered_at > b.opened_at))))
							AND NOT ` + atAround("d.address_space_id", "d.address", "g.device_id = d.device_id") + `))`,
		seen + `INSERT INTO addresses AS a (org_id, address_space_id, ip, router_device_id)
			SELECT DISTINCT ON (i.address_space_id COLLATE "C", i.ip) $1::text, i.address_space_id, i.ip, d.device_id
			FROM seen o
			JOIN (` + listedOrNamed + `) i ON i.org_id = $1 AND i.address_space_id = o.space AND i.ip = o.ip
			JOIN infrastructure_devices d ON d.org_id = $1 AND d.infrastructure_device_id = i.infrastructure_device_id AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL
			JOIN device_macs m ON m.org_id = $1 AND m.mac = o.mac AND m.device_id = d.device_id
			WHERE NOT EXISTS (SELECT 1 FROM addresses x WHERE x.org_id = $1 AND x.address_space_id = i.address_space_id AND x.ip = i.ip AND x.router_device_id IS NOT NULL)
				AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = i.address_space_id AND b.ip = i.ip AND b.closed_at IS NULL AND ` + aGateways + `)
			ORDER BY i.address_space_id COLLATE "C", i.ip, d.device_id
			ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET router_device_id = EXCLUDED.router_device_id`,
	} {
		if _, err := tx.Exec(ctx, sql, string(e.batch.Org), spaces, ips, macs, virtual, times); err != nil {
			return fmt.Errorf("ingest: checking what routers say about their addresses: %w", err)
		}
	}
	return nil
}

// Both the saved-poll preview and the authoritative release use this
// exact owner and host predicate.
var letHosts = `bindings b JOIN devices h USING (org_id, device_id)
		WHERE a.org_id = $1 AND b.org_id = $1 AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.closed_at IS NULL AND h.kind = 'mac'
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.device_id = a.router_device_id AND d.address_space_id = a.address_space_id AND d.address = a.ip AND ` + inventory.InService("d") + `)`

// letGo takes the addresses from a polled device that go with MACs that aren't its own after all.
func letGo(ctx context.Context, tx pgx.Tx, org, device string) error {
	if _, err := tx.Exec(ctx, `UPDATE addresses a SET router_device_id = NULL FROM `+letHosts+` AND a.router_device_id = $2`, org, device); err != nil {
		return fmt.Errorf("ingest: taking addresses from a device: %w", err)
	}
	return nil
}

// sayWhereTheyAre has the devices whose addresses were read answer for those, now that it's known
// which are their own, and with which MACs. The others are other devices' addresses, or nobody's, and
// what a switch says about them is no sighting of anybody.
func (s *switches) sayWhereTheyAre(ctx context.Context) error {
	for _, id := range slices.Sorted(maps.Keys(s.devices)) {
		p := s.devices[id]
		if len(p.listed) == 0 || p.Device == "" {
			continue
		}
		if err := s.loadNotOwn(ctx, p); err != nil {
			return err
		}
		rows, _ := s.Query(ctx, `SELECT a.address_space_id, a.ip, a.if_index FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
			WHERE a.org_id = $1 AND a.infrastructure_device_id = $2 AND `+itsOwnAddress+`
				AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = a.org_id AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.closed_at IS NULL AND `+aGateways+`)
			ORDER BY 1, 2`, s.org, p.ID)
		var k identity.AddrKey
		var index int64
		own := map[identity.AddrKey]uint32{}
		if _, err := pgx.ForEachRow(rows, []any{(*string)(&k.Space), &k.IP, &index}, func() error { own[k] = uint32(index); return nil }); err != nil { //nolint:gosec // that's what it was
			return fmt.Errorf("ingest: reading which addresses are a device's own: %w", err)
		}
		// A loopback has no MAC, and one that has somebody else's isn't better off. Any that's surely the
		// device's will do for those.
		var any identity.MAC
		if p.ports != nil {
			for _, m := range p.ports.MACs() {
				if !p.ports.NotOwn[m] {
					any = m
					break
				}
			}
		}
		for _, l := range p.listed {
			for _, k := range l.addrs {
				i, ok := own[k]
				if !ok {
					continue
				}
				mac := any
				if p.ports != nil {
					if x := p.ports.ByIndex(i); x != nil && !x.MAC.IsZero() && !p.ports.NotOwn[x.MAC] {
						mac = x.MAC
					}
				}
				if mac.IsZero() {
					continue
				}
				s.evidence.batch.Observations = append(s.evidence.batch.Observations, identity.Observation{
					Space: k.Space, Site: identity.SiteID(p.Site), IP: k.IP, MAC: mac, Method: identity.MethodSNMPAddresses, Reporter: p.ID,
					ObservedAt: l.at, ReceivedAt: l.received, Interval: defaultIntervals["snmp_addresses"], Baseline: p.baseline(l.at),
				})
			}
		}
	}
	return nil
}

// listing is a reading of the addresses that a device lists as its own.
type listing struct {
	addrs        []identity.AddrKey
	at, received time.Time
}

// claimsAgain is how long after a switch has first listed somebody's MAC it's told, if it still does. Not
// everything is known at the first reading, such as which ports lead to it.
const claimsAgain = 10 * time.Minute

// noteClaims notes whose MACs a device lists although they aren't its own, and says so once for each.
func (s *switches) noteClaims(ctx context.Context, p *polled, device identity.DeviceID, hosts []identity.Claimed) error {
	now := s.evidence.batch.Now
	for _, h := range hosts {
		if _, err := s.Exec(ctx, `INSERT INTO infrastructure_claims (org_id, infrastructure_device_id, mac, first_at) VALUES ($1, $2, $3::macaddr, $4) ON CONFLICT DO NOTHING`,
			s.org, p.ID, h.MAC.String(), now); err != nil {
			return fmt.Errorf("ingest: noting whose addresses a switch claims: %w", err)
		}
		tag, err := s.Exec(ctx, `UPDATE infrastructure_claims SET told_at = $4 WHERE org_id = $1 AND infrastructure_device_id = $2 AND mac = $3::macaddr AND told_at IS NULL AND first_at <= $5`,
			s.org, p.ID, h.MAC.String(), now, now.Add(-claimsAgain))
		if err != nil {
			return fmt.Errorf("ingest: noting that a switch's claim was told: %w", err)
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		claim := &eventsv1.SwitchClaimsHost{InfrastructureDeviceId: p.ID, Name: p.Name, Mac: h.MAC[:], ClaimedDeviceId: string(h.Device)}
		if p.ports != nil {
			for _, x := range p.ports.List {
				if x.MAC == h.MAC {
					claim.Interface = x.Name
					break
				}
			}
		}
		at, behind := topology.Location{}, false
		err = s.QueryRow(ctx, `SELECT infrastructure_device_id, port, vlan, `+onlyBehind+` FROM locations l WHERE org_id = $1 AND mac IN (SELECT mac FROM device_macs WHERE org_id = $1 AND device_id = $2)
			ORDER BY current DESC, last_seen DESC LIMIT 1`, s.org, h.Device).Scan(&at.Device, &at.Port, &at.VLAN, &behind)
		if err == nil {
			claim.PluggedIn = s.place(at)
			claim.PluggedIn.SomewhereBehind = behind
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("ingest: finding out where a device is plugged in: %w", err)
		}
		id := string(device)
		s.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), DeviceId: &id, Detail: &eventsv1.Event_SwitchClaimsHost{SwitchClaimsHost: claim}})
	}
	return nil
}

// askAbout notes which of those MACs an eye has seen at an address that the device lists too, though nobody can
// tell whose they are. People are asked about those.
func (s *switches) askAbout(ctx context.Context, p *polled, hosts []identity.Claimed, listed map[identity.MAC]identity.AddrKey) error {
	if len(p.macs) == 0 {
		return nil
	}
	var macs, spaces []string
	var ips []netip.Addr
	for _, h := range hosts {
		if k, ok := listed[h.MAC]; ok && !h.Surely {
			macs, spaces, ips = append(macs, h.MAC.String()), append(spaces, string(k.Space)), append(ips, k.IP)
		}
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_claims c SET listed_space_id = n.space, listed_ip = n.ip
		FROM infrastructure_claims o LEFT JOIN unnest($3::macaddr[], $4::text[], $5::inet[]) AS n (mac, space, ip) ON n.mac = o.mac
		WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND (c.org_id, c.infrastructure_device_id, c.mac) = (o.org_id, o.infrastructure_device_id, o.mac)
			AND (c.listed_space_id, c.listed_ip) IS DISTINCT FROM (n.space, n.ip)`, s.org, p.ID, macs, spaces, ips); err != nil {
		return fmt.Errorf("ingest: noting what to ask about a switch's interfaces: %w", err)
	}
	return nil
}
