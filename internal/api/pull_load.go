package api

import (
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
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// virtualKept is for how long a virtual gateway counts after it was seen for the last time. It isn't noted more
// often than once an hour, and a segment can be quiet for a while.
const virtualKept = 7 * 24 * time.Hour

// WhatIfPulled implements the service.
func (s topologyService) WhatIfPulled(ctx context.Context, req *connect.Request[apiv1.WhatIfPulledRequest]) (*connect.Response[apiv1.WhatIfPulledResponse], error) {
	var in *pullInput
	msg, orgID := req.Msg, caller(ctx).orgID
	if msg.GetVlan() != 0 {
		resp, err := s.whatIfVLANOff(ctx, orgID, msg)
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(resp), nil
	}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if msg.GetDeviceId() != "" {
			msg = &apiv1.WhatIfPulledRequest{Port: msg.GetPort(), OtherNodeId: msg.GetOtherNodeId(), OtherPort: msg.GetOtherPort()}
			err := tx.QueryRow(ctx, `SELECT 'd-' || infrastructure_device_id, site_id FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2 AND `+inventory.InService("infrastructure_devices")+` ORDER BY 1 LIMIT 1`,
				orgID, req.Msg.GetDeviceId()).Scan(&msg.NodeId, &msg.SiteId)
			if err != nil {
				return notFound(err, errNotOnMap, "looking for a switch")
			}
		}
		sites, also, more, err := connectedSites(ctx, tx, orgID, msg.GetSiteId(), s.now())
		if err != nil {
			return err
		}
		if in, err = loadPull(ctx, tx, orgID, sites, also, s.now()); err != nil {
			return err
		}
		if more {
			in.sites = sites
		}
		if len(sites) == 1 || !strings.HasPrefix(msg.GetNodeId(), "u-") && !strings.HasPrefix(msg.GetOtherNodeId(), "u-") {
			return nil
		}
		// Something that nobody polls goes by what's heard of it, and on the map, that's only what this site hears.
		own, _, err := loadWiring(ctx, tx, orgID, sites[:1], s.now())
		if err != nil {
			return err
		}
		small, large := wireMap(own), wireAll(in)
		msg = &apiv1.WhatIfPulledRequest{NodeId: sameNode(small, large, msg.GetNodeId()), Port: msg.GetPort(), OtherNodeId: sameNode(small, large, msg.GetOtherNodeId()), OtherPort: msg.GetOtherPort()}
		return nil
	})
	if err != nil {
		return nil, err
	}
	p := newPuller(in)
	resp, err := p.answer(msg)
	if err != nil {
		return nil, err
	}
	if err := s.sayWhatTheyAre(ctx, orgID, p.lostOn); err != nil {
		return nil, err
	}
	if err := s.nameThem(ctx, orgID, resp); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func notFound(err, what error, doing string) error {
	if err == pgx.ErrNoRows { //nolint:errorlint // Scan returns it as it is
		return what
	}
	return fmt.Errorf("%s: %w", doing, err)
}

// maxPulledSites is how many sites are read for one pull. What's beyond that can only make an answer less certain.
const maxPulledSites = 5

// connectedSites returns a site, and the others that its cables lead to, the nearest first, also through a switch that nobody reads and that both hear.
// also are the polled devices that hear one of those. more says that there are more sites than are read at once.
func connectedSites(ctx context.Context, q db.Querier, orgID, siteID string, now time.Time) (sites, also []string, more bool, err error) {
	sites = []string{siteID}
	for next := sites; len(next) > 0; {
		var hear []string
		for _, id := range next {
			ids, err := heardElsewhere(ctx, q, orgID, id, now)
			if err != nil {
				return nil, nil, false, err
			}
			hear = append(hear, ids...)
		}
		also = append(also, hear...)
		rows, _ := q.Query(ctx, wiredTo+` SELECT DISTINCT d.site_id FROM (SELECT id FROM ids UNION SELECT unnest($3::text[])) ids
			JOIN infrastructure_devices d ON d.org_id = $1 AND d.infrastructure_device_id = ids.id AND `+inventory.InService("d")+` ORDER BY 1`, orgID, next, hear)
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, nil, false, fmt.Errorf("looking for connected sites: %w", err)
		}
		next = nil
		for _, id := range found {
			switch {
			case slices.Contains(sites, id):
			case len(sites) == maxPulledSites:
				more = true
			default:
				sites, next = append(sites, id), append(next, id)
			}
		}
	}
	slices.Sort(also)
	return sites, slices.Compact(also), more, nil
}

func wireAll(in *pullInput) *mapMaker {
	in.everywhere = true
	return wireMap(in.mapInput)
}

// sameNode finds a node of one map on another one: it's on the same port, and announces the same. There can be several on one port.
func sameNode(small, large *mapMaker, id string) string {
	if !strings.HasPrefix(id, "u-") {
		return id
	}
	n, best, most := small.nodes[id], id, 0
	for _, key := range slices.Sorted(maps.Keys(small.links)) {
		l := small.links[key]
		if l.b.node != id {
			continue
		}
		for _, other := range slices.Sorted(maps.Keys(large.links)) {
			o := large.links[other]
			if o.a != l.a || !strings.HasPrefix(o.b.node, "u-") || len(o.now) == 0 {
				continue
			}
			is, fits := large.nodes[o.b.node], 1
			if is.GetName() == n.GetName() {
				fits += 2
			}
			if is.GetMac() == n.GetMac() {
				fits += 4
			}
			if fits > most {
				best, most = o.b.node, fits
			}
		}
	}
	return best
}

// loadPull reads all that it takes to tell who would lose their connection.
func loadPull(ctx context.Context, q db.Querier, orgID string, sites, also []string, now time.Time) (*pullInput, error) {
	wiring, ids, err := loadWiring(ctx, q, orgID, sites, now, also...)
	if err != nil {
		return nil, err
	}
	in := &pullInput{
		mapInput: wiring, states: map[place]portState{}, owners: map[string]pulledDevice{}, addresses: map[string][]spaceNet{}, eyeDevices: map[string]bool{}, stacks: map[string]uint32{},
		spaces: map[string]string{}, critical: map[string]bool{},
	}
	fail := func(what string, err error) (*pullInput, error) {
		return nil, fmt.Errorf("reading %s for what's pulled: %w", what, err)
	}

	rows, _ := q.Query(ctx, `
		SELECT i.infrastructure_device_id, i.name, i.admin_status NOT IN ('up', '') OR i.oper_status NOT IN ('up', 'unknown', ''), coalesce(i.mlag_id, 0), i.physical,
			i.tagged_vlans || i.untagged_vlans <> '{}', i.role = 'uplink', i.tagged_vlans || i.untagged_vlans || coalesce(i.pvid, 0)
		FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($2)`, orgID, ids)
	var id, name string
	var state portState
	var vlans []int
	var uplink bool
	var listed []place // the uplinks that say which VLANs are on them
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &state.down, &state.mlag, &state.physical, &state.read, &uplink, &vlans}, func() error {
		s := state
		s.vlans = map[int]bool{}
		for _, v := range vlans {
			s.vlans[v] = true
		}
		in.states[place{"d-" + id, name}] = s
		if uplink && s.read {
			listed = append(listed, place{id, name})
		}
		return nil
	}); err != nil {
		return fail("the ports", err)
	}

	at, err := loadAddresses(ctx, q, orgID, now)
	if err != nil {
		return nil, err
	}
	rows, _ = q.Query(ctx, `SELECT DISTINCT device_id FROM device_tags WHERE org_id = $1 AND lower(tag) = $2`, orgID, criticalTag)
	if _, err := pgx.ForEachRow(rows, []any{&id}, func() error { in.critical[id] = true; return nil }); err != nil {
		return fail("the tags", err)
	}

	// A switch forgets a device that says nothing for some minutes, and keeps its place. It counts for as long as the
	// device is at its address.
	rows, _ = q.Query(ctx, `
		SELECT m.device_id, l.mac::text, l.infrastructure_device_id, l.port, l.vlan, NOT l.current, d.known
		FROM infrastructure_devices i JOIN locations l ON l.org_id = i.org_id AND l.infrastructure_device_id = i.infrastructure_device_id
		JOIN LATERAL (SELECT device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = l.mac AND m.address_space_id IN ('', i.address_space_id)
			ORDER BY m.address_space_id DESC LIMIT 1) m ON true
		JOIN devices d ON d.org_id = $1 AND d.device_id = m.device_id
		WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($2) ORDER BY m.device_id, l.infrastructure_device_id, l.port, l.mac, l.vlan`, orgID, ids)
	var x pulledMAC
	var d pulledDevice
	var mac string
	placed, used := map[string]bool{}, map[int]bool{}
	if _, err := pgx.ForEachRow(rows, []any{&x.device, &mac, &x.at.node, &x.at.port, &x.vlan, &x.quiet, &d.known}, func() error {
		one := x
		one.at.node, one.addresses = "d-"+x.at.node, at[deviceMAC{x.device, mac}].list
		if x.quiet && len(one.addresses) == 0 {
			return nil
		}
		one.cached = x.quiet && !at[deviceMAC{x.device, mac}].seen
		placed[x.device], used[x.vlan] = true, true
		d.critical = in.critical[x.device]
		in.macs, in.owners[x.device] = append(in.macs, one), d
		return nil
	}); err != nil {
		return fail("the devices", err)
	}
	if err := loadPlaceless(ctx, q, orgID, ids, at, placed, in); err != nil {
		return nil, err
	}
	if err := loadHeardVLANs(ctx, q, orgID, listed, used, in); err != nil {
		return nil, err
	}

	rows, _ = q.Query(ctx, `SELECT infrastructure_device_id, address_space_id FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)`, orgID, ids)
	var space string
	if _, err := pgx.ForEachRow(rows, []any{&id, &space}, func() error { in.spaces["d-"+id] = space; return nil }); err != nil {
		return fail("the address spaces", err)
	}
	rows, _ = q.Query(ctx, `SELECT DISTINCT address_space_id, cidr FROM ranges WHERE org_id = $1`, orgID)
	if in.networks, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (n spaceNet, err error) { return n, row.Scan(&n.space, &n.net) }); err != nil {
		return fail("the networks", err)
	}
	rows, _ = q.Query(ctx, `
		SELECT x.infrastructure_device_id, x.address_space_id, x.ip, x.prefix_length FROM infrastructure_addresses x JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE x.org_id = $1 AND x.infrastructure_device_id = ANY ($2) AND x.prefix_length > 0 AND (x.address_space_id = d.address_space_id AND x.ip = d.address
			OR EXISTS (SELECT 1 FROM addresses a WHERE a.org_id = $1 AND a.address_space_id = x.address_space_id AND a.ip = x.ip AND a.router_device_id = d.device_id))
		ORDER BY 1, 2, 3`, orgID, ids)
	var own spaceNet
	var ip netip.Addr
	var bits int
	if _, err := pgx.ForEachRow(rows, []any{&id, &own.space, &ip, &bits}, func() error {
		if ip = ip.Unmap(); bits <= ip.BitLen() {
			in.addresses["d-"+id] = append(in.addresses["d-"+id], spaceNet{own.space, netip.PrefixFrom(ip, bits)})
		}
		return nil
	}); err != nil {
		return fail("the routers' addresses", err)
	}
	if err := loadGateways(ctx, q, orgID, now, in); err != nil {
		return nil, err
	}
	if err := loadPulledEyes(ctx, q, orgID, sites, in, at); err != nil {
		return nil, err
	}

	rows, _ = q.Query(ctx, `SELECT infrastructure_device_id, count(*) FROM infrastructure_units WHERE org_id = $1 AND infrastructure_device_id = ANY ($2) AND class = 'chassis' GROUP BY 1 HAVING count(*) > 1`, orgID, ids)
	var units uint32
	if _, err := pgx.ForEachRow(rows, []any{&id, &units}, func() error { in.stacks["d-"+id] = units; return nil }); err != nil {
		return fail("the stacks", err)
	}
	return in, nil
}

type deviceMAC struct{ device, mac string }

// heldAddresses are the addresses that a MAC has, and whether anybody but a router has seen it at one of them lately.
type heldAddresses struct {
	list []spaceAddress
	seen bool
}

// notOnlyRouters is an SQL condition: that somebody other than a router has seen the device at the address of the open
// binding b lately, by the time $2. A router remembers for hours who has left. Lately is an hour, or two rounds of the
// slowest eye that sweeps there. Whoever only passed on a name hasn't seen anybody.
const notOnlyRouters = `EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) s WHERE s ->> 'method' NOT IN ('snmp_neighbors', 'snmp_addresses') AND s ->> 'method' NOT LIKE '%\_name'
	AND (s ->> 'last')::timestamptz > $2::timestamptz - greatest(interval '1 hour', 2 * (SELECT max(r.sweep_every) FROM ranges r
		WHERE r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND r.cidr >>= b.ip)))`

// loadAddresses reads which addresses everybody has now, all at once: one by one, it takes minutes with many devices.
// Addresses that are only good on one link say nothing about the network.
func loadAddresses(ctx context.Context, q db.Querier, orgID string, now time.Time) (map[deviceMAC]heldAddresses, error) {
	rows, _ := q.Query(ctx, `SELECT b.device_id, coalesce(b.mac::text, ''), b.address_space_id, b.ip, `+notOnlyRouters+`
		FROM bindings b WHERE b.org_id = $1 AND b.closed_at IS NULL AND b.device_id IS NOT NULL ORDER BY b.address_space_id, b.ip`, orgID, now)
	at := map[deviceMAC]heldAddresses{}
	var of deviceMAC
	var a spaceAddress
	var seen bool
	if _, err := pgx.ForEachRow(rows, []any{&of.device, &of.mac, &a.space, &a.ip, &seen}, func() error {
		held := at[of]
		if one := (spaceAddress{a.space, a.ip.Unmap()}); !one.ip.IsLinkLocalUnicast() {
			held.list = append(held.list, one)
		}
		held.seen = held.seen || seen
		at[of] = held
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading the addresses for what's pulled: %w", err)
	}
	return at, nil
}

// loadPlaceless finds the devices that have an address, and that no switch knows a port of. Somebody else's switch,
// which this one isn't connected to, is a place too. Whoever is behind a router that isn't polled is only known by the
// address, and is among them.
func loadPlaceless(ctx context.Context, q db.Querier, orgID string, ids []string, at map[deviceMAC]heldAddresses, placed map[string]bool, in *pullInput) error {
	of := map[string][]spaceAddress{}
	for who, held := range at {
		if !placed[who.device] {
			of[who.device] = append(of[who.device], held.list...)
		}
	}
	rows, _ := q.Query(ctx, `SELECT d.device_id, coalesce(d.site_id, ''), d.known, `+inventory.Stranger+` FROM unnest($2::text[]) x (id) JOIN devices d ON d.org_id = $1 AND d.device_id = x.id
		WHERE d.kind IN ('mac', 'provisional') AND d.status = 'active' AND NOT EXISTS (SELECT 1 FROM device_macs m JOIN locations l ON l.org_id = $1 AND l.mac = m.mac AND NOT l.infrastructure_device_id = ANY ($3)
			WHERE m.org_id = $1 AND m.device_id = d.device_id) ORDER BY 1`, orgID, slices.Collect(maps.Keys(of)), ids)
	var id, site string
	var known, foreign bool
	index := map[string]int{}
	var found []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &site, &known, &foreign}, func() error {
		index[id], found = len(in.placeless), append(found, id)
		in.placeless = append(in.placeless, pulledMAC{device: id, addresses: of[id], foreign: foreign, site: site})
		in.owners[id] = pulledDevice{critical: in.critical[id], known: known}
		return nil
	}); err != nil {
		return fmt.Errorf("reading who isn't on any port: %w", err)
	}
	// A switch between others hears them, and that says on which side of it they are.
	rows, _ = q.Query(ctx, `SELECT DISTINCT m.device_id, r.infrastructure_device_id, r.port, r.vlan FROM device_macs m JOIN forwarding_runs r ON r.org_id = $1 AND r.mac = m.mac AND r.last_at IS NULL
		WHERE m.org_id = $1 AND m.device_id = ANY ($2) AND r.infrastructure_device_id = ANY ($3)`, orgID, found, ids)
	var node, port string
	var vlan int
	if _, err := pgx.ForEachRow(rows, []any{&id, &node, &port, &vlan}, func() error {
		x := &in.placeless[index[id]]
		x.heard = append(x.heard, hearing{place{"d-" + node, port}, vlan})
		return nil
	}); err != nil {
		return fmt.Errorf("reading where those are heard: %w", err)
	}
	return nil
}

// loadHeardVLANs adds the VLANs that somebody is heard in on an uplink, though the switch doesn't list them there. A
// core switch has everybody on each of its uplinks, so it only asks about ports that lack a VLAN that's in use.
func loadHeardVLANs(ctx context.Context, q db.Querier, orgID string, uplinks []place, used map[int]bool, in *pullInput) error {
	var devices, ports []string
	lacking := map[int]bool{}
	for _, p := range uplinks {
		has, asks := in.states[place{"d-" + p.node, p.port}].vlans, false
		for vlan := range used {
			if vlan != 0 && !has[vlan] {
				asks, lacking[vlan] = true, true
			}
		}
		if asks {
			devices, ports = append(devices, p.node), append(ports, p.port)
		}
	}
	// Nearly everybody is in a VLAN that all of these list. Leaving those out takes half a second where all took eight.
	rows, _ := q.Query(ctx, `SELECT DISTINCT r.infrastructure_device_id, r.port, r.vlan FROM unnest($2::text[], $3::text[]) p (device, port)
		JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = p.device AND r.port = p.port AND r.last_at IS NULL
		WHERE r.vlan = ANY ($4::integer[])`, orgID, devices, ports, slices.Sorted(maps.Keys(lacking)))
	var p place
	var vlan int
	if _, err := pgx.ForEachRow(rows, []any{&p.node, &p.port, &vlan}, func() error {
		in.states[place{"d-" + p.node, p.port}].vlans[vlan] = true
		return nil
	}); err != nil {
		return fmt.Errorf("reading which VLANs are heard on the uplinks: %w", err)
	}
	return nil
}

// loadGateways reads which gateways somebody names, and where those are that nobody polls.
func loadGateways(ctx context.Context, q db.Querier, orgID string, now time.Time, in *pullInput) error {
	rows, _ := q.Query(ctx, `
		WITH named AS (
			SELECT r.address_space_id AS space, g.ip, g.mac, g.device_id, false AS virtual FROM eye_gateways g
				JOIN ranges r ON r.org_id = g.org_id AND r.eye_id = g.eye_id AND r.interface = g.interface AND r.kind = 'attached' AND g.ip << r.cidr
				-- An eye's former gateway is remembered for a while. Since it names another one, that isn't it any more.
				WHERE g.org_id = $1 AND NOT EXISTS (SELECT 1 FROM eye_gateways o WHERE o.org_id = $1 AND o.eye_id = g.eye_id AND o.interface = g.interface AND family(o.ip) = family(g.ip)
					AND o.mac IS NOT NULL AND o.said_at > g.said_at + interval '1 hour')
			UNION SELECT address_space_id, ip, mac, NULL, true FROM virtual_gateways WHERE org_id = $1 AND last_seen > $2)
		SELECT DISTINCT ON (n.space, n.ip, n.virtual, polled) n.space, n.ip, n.virtual, coalesce(d.device_id, ''), coalesce(`+calledName+`, ''), coalesce(p.id, '') AS polled, l.infrastructure_device_id, l.port, l.vlan
		FROM named n
		LEFT JOIN LATERAL (SELECT b.mac, b.device_id FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = n.space AND b.ip = n.ip AND b.closed_at IS NULL) b ON true
		LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(n.device_id, b.device_id)
		LEFT JOIN LATERAL (SELECT i.infrastructure_device_id AS id FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id IS NOT NULL AND (i.device_id = d.device_id
			OR NOT n.virtual AND i.device_id = (SELECT a.router_device_id FROM addresses a WHERE a.org_id = $1 AND a.address_space_id = n.space AND a.ip = n.ip)) ORDER BY 1 LIMIT 1) p ON true
		LEFT JOIN LATERAL (SELECT l.infrastructure_device_id, l.port, l.vlan FROM locations l WHERE l.org_id = $1 AND l.current AND p.id IS NULL
			AND (l.mac IN (n.mac, b.mac) OR NOT n.virtual AND l.mac IN (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = d.device_id))
			ORDER BY l.mac = coalesce(n.mac, b.mac) DESC, l.last_seen DESC, l.mac, l.vlan LIMIT 1) l ON true
		ORDER BY n.space, n.ip, n.virtual, polled, l.port`, orgID, now.Add(-virtualKept))
	var g namedGateway
	var node, port *string
	var vlan *int
	if _, err := pgx.ForEachRow(rows, []any{&g.space, &g.ip, &g.virtual, &g.device, &g.name, &g.node, &node, &port, &vlan}, func() error {
		one := g
		if one.ip = g.ip.Unmap(); one.node != "" {
			one.node = "d-" + one.node
		} else if node != nil && in.has("d-"+*node) {
			one.at = &pulledMAC{at: place{"d-" + *node, *port}, vlan: *vlan}
		}
		if one.name == "" {
			one.name = one.ip.String()
		}
		in.gateways = append(in.gateways, one)
		return nil
	}); err != nil {
		return fmt.Errorf("reading the gateways for what's pulled: %w", err)
	}
	return nil
}

// loadPulledEyes reads where the eyes are, what they hear, and what they read.
func loadPulledEyes(ctx context.Context, q db.Querier, orgID string, sites []string, in *pullInput, held map[deviceMAC]heldAddresses) error {
	at := map[string]int{}
	rows, _ := q.Query(ctx, `SELECT e.eye_id, e.name, NOT (e.site_id = ANY ($2)), EXISTS (SELECT 1 FROM eye_outages o WHERE o.org_id = $1 AND o.eye_id = e.eye_id AND o.ended_at IS NULL),
			ARRAY(SELECT i.name FROM infrastructure_devices i WHERE i.org_id = $1 AND i.poller_eye_id = e.eye_id ORDER BY lower(i.name), i.infrastructure_device_id)
		FROM eyes e WHERE e.org_id = $1 ORDER BY lower(e.name), e.eye_id`, orgID, sites)
	if _, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		var e pulledEye
		err := row.Scan(&e.id, &e.name, &e.elsewhere, &e.off, &e.reads)
		at[e.id], in.eyes = len(in.eyes), append(in.eyes, e)
		return struct{}{}, err
	}); err != nil {
		return fmt.Errorf("reading the eyes for what's pulled: %w", err)
	}
	var id, iface string
	var n spaceNet
	rows, _ = q.Query(ctx, `SELECT DISTINCT eye_id, address_space_id, cidr, interface FROM ranges WHERE org_id = $1 AND kind = 'attached' AND eye_id IS NOT NULL ORDER BY 1, 2, 3`, orgID)
	if _, err := pgx.ForEachRow(rows, []any{&id, &n.space, &n.net, &iface}, func() error {
		if i, ok := at[id]; ok {
			e := &in.eyes[i]
			e.hears = append(e.hears, n)
			if e.byInterface == nil {
				e.byInterface = map[string][]spaceNet{}
			}
			e.byInterface[iface] = append(e.byInterface[iface], n)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("reading what the eyes hear: %w", err)
	}
	var device, node, port *string
	var mac string
	var vlan *int
	rows, _ = q.Query(ctx, `SELECT c.eye_id, m.device_id, l.infrastructure_device_id, l.port, l.vlan, c.mac::text FROM eye_cards c LEFT JOIN device_macs m ON m.org_id = $1 AND m.mac = c.mac
		LEFT JOIN locations l ON l.org_id = $1 AND l.mac = c.mac AND l.current WHERE c.org_id = $1 ORDER BY 1, 3, 4, 5, 2`, orgID)
	if _, err := pgx.ForEachRow(rows, []any{&id, &device, &node, &port, &vlan, &mac}, func() error {
		if device != nil {
			in.eyeDevices[*device] = true
		}
		if i, ok := at[id]; ok && node != nil && in.has("d-"+*node) {
			x := pulledMAC{at: place{"d-" + *node, *port}, vlan: *vlan}
			if device != nil {
				x.device = *device
				x.addresses = held[deviceMAC{x.device, mac}].list
			}
			in.eyes[i].at = append(in.eyes[i].at, x)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("reading where the eyes are: %w", err)
	}
	return nil
}

// has reports whether a polled device is among those that were read.
func (in *pullInput) has(node string) bool {
	return slices.ContainsFunc(in.devices, func(d mapDevice) bool { return mapID(&d) == node })
}

// nameThem adds what the listed devices are called. That's asked for last, because there can be very many devices,
// and only a few are listed.
func (s topologyService) nameThem(ctx context.Context, orgID string, resp *apiv1.WhatIfPulledResponse) error {
	named := map[string][]*apiv1.Named{}
	var ids []string
	add := func(n *apiv1.Named) { named[n.GetId()], ids = append(named[n.GetId()], n), append(ids, n.GetId()) }
	for _, server := range resp.GetVlanOff().GetServers() {
		add(server.GetDevice().GetDevice())
	}
	for _, p := range resp.GetVlanOff().GetQuietPorts().GetList() {
		add(p.GetDevice().GetDevice())
	}
	for _, g := range resp.GetGroups() {
		for _, d := range g.GetList() {
			add(d.GetDevice())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, _ := s.pool.Query(ctx, `SELECT d.device_id, coalesce(`+calledName+`, '') FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2)`, orgID, ids)
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		for _, n := range named[id] {
			n.Name = name
		}
		return nil
	}); err != nil {
		return fmt.Errorf("reading what the devices are called: %w", err)
	}
	for _, g := range resp.GetGroups() {
		sortPulled(g.GetList())
	}
	return nil
}

// sayWhatTheyAre adds what kind of device each one is that's cut off, and how many there are of each kind. That goes for all of them, listed or not.
func (s topologyService) sayWhatTheyAre(ctx context.Context, orgID string, lost map[*apiv1.WhatIfPulledResponse_Group][]string) error {
	var ids []string
	for _, on := range lost {
		ids = append(ids, on...)
	}
	if len(ids) == 0 {
		return nil
	}
	types := map[string]string{}
	rows, _ := s.pool.Query(ctx, `SELECT device_id, coalesce(type, '') FROM device_types_now WHERE org_id = $1 AND device_id = ANY ($2)`, orgID, ids)
	var id, is string
	if _, err := pgx.ForEachRow(rows, []any{&id, &is}, func() error { types[id] = is; return nil }); err != nil {
		return fmt.Errorf("reading what kind of devices they are: %w", err)
	}
	for g, on := range lost {
		count := map[string]uint32{}
		for _, id := range on {
			count[types[id]]++
		}
		for is, n := range count {
			g.Kinds = append(g.Kinds, &apiv1.WhatIfPulledResponse_Kind{Type: is, Devices: n})
		}
		// Those that nobody knows come last.
		slices.SortFunc(g.Kinds, func(a, b *apiv1.WhatIfPulledResponse_Kind) int {
			return cmp.Or(oldLast(a.GetType() != "", b.GetType() != ""), cmp.Compare(b.GetDevices(), a.GetDevices()), strings.Compare(a.GetType(), b.GetType()))
		})
		for _, d := range g.GetList() {
			d.Type = types[d.GetDevice().GetId()]
		}
	}
	return nil
}
