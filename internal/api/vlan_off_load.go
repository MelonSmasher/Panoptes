package api

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
)

// What's read to tell who would lose a VLAN: the wiring wherever it is, and then only the devices that are in it, with everything else that those have.
// It's a fixed number of queries, however many devices there are.

// startsInDataVLAN are the types of devices that are heard in the VLAN of the computer behind them, before they know their own.
var startsInDataVLAN = []string{"VoIP phone", "VoIP adapter"}

// whatIfVLANOff answers it for a request that names a VLAN.
func (s topologyService) whatIfVLANOff(ctx context.Context, orgID string, msg *apiv1.WhatIfPulledRequest) (*apiv1.WhatIfPulledResponse, error) {
	if v := msg.GetVlan(); v < 1 || v > 4094 {
		return nil, errNotInVLAN
	}
	var resp *apiv1.WhatIfPulledResponse
	var o *vlanOff
	var ranks map[string]int
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		msg, err := pickedSwitch(ctx, tx, orgID, msg)
		if err != nil {
			return err
		}
		in, err := loadVLANOff(ctx, tx, orgID, msg.GetSiteId(), int(msg.GetVlan()), s.now())
		if err != nil {
			return err
		}
		if o, err = whatIfVLANOff(in, msg); err != nil {
			return err
		}
		needs, err := whoNeeds(ctx, tx, orgID, o.lostTo(), o.nets, s.cfg.Proxies.has, s.now())
		if err != nil {
			return err
		}
		resp = o.say(needs)
		ranks = needs.serverRanks()
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.sayWhatTheyAre(ctx, orgID, o.lostOn); err != nil {
		return nil, err
	}
	if err := s.nameThem(ctx, orgID, resp); err != nil {
		return nil, err
	}
	for _, g := range resp.GetGroups() {
		prioritizeServers(g.List, ranks)
	}
	return resp, nil
}

// pickedSwitch puts the node of a switch in the inventory into a request that names it by its device.
func pickedSwitch(ctx context.Context, q db.Querier, orgID string, msg *apiv1.WhatIfPulledRequest) (*apiv1.WhatIfPulledRequest, error) {
	if msg.GetDeviceId() == "" {
		return msg, nil
	}
	one := &apiv1.WhatIfPulledRequest{Port: msg.GetPort(), OtherNodeId: msg.GetOtherNodeId(), OtherPort: msg.GetOtherPort(), Vlan: msg.GetVlan()}
	err := q.QueryRow(ctx, `SELECT 'd-' || infrastructure_device_id, site_id FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2 AND `+inventory.InService("infrastructure_devices")+` ORDER BY 1 LIMIT 1`,
		orgID, msg.GetDeviceId()).Scan(&one.NodeId, &one.SiteId)
	if err != nil {
		return nil, notFound(err, errNotOnMap, "looking for a switch")
	}
	return one, nil
}

// vlanLoader reads it.
type vlanLoader struct {
	q    db.Querier
	org  string
	ids  []string // the switches
	now  time.Time
	vlan int
	in   *vlanInput
}

func loadVLANOff(ctx context.Context, q db.Querier, orgID, siteID string, vlan int, now time.Time) (*vlanInput, error) {
	sites, err := sitesWithVLAN(ctx, q, orgID, siteID, vlan)
	if err != nil {
		return nil, err
	}
	wiring, ids, err := loadWiring(ctx, q, orgID, sites, now)
	if err != nil {
		return nil, err
	}
	l := &vlanLoader{q, orgID, ids, now, vlan, &vlanInput{
		pullInput: &pullInput{
			mapInput: wiring, states: map[place]portState{}, owners: map[string]pulledDevice{}, addresses: map[string][]spaceNet{}, eyeDevices: map[string]bool{}, stacks: map[string]uint32{}, spaces: map[string]string{}, critical: map[string]bool{},
		},
		vlan: vlan, site: siteID, heard: map[place]map[string]bool{}, networks: map[int][]vlanNetwork{}, tagged: map[place]bool{}, untagged: map[place]bool{}, phones: map[string]bool{}, held: map[string][]spaceAddress{}, seen: map[string][]spaceAddress{},
		types: map[string]string{}, nextHops: map[string][]spaceAddress{}, tellsWifi: map[string][]string{}, homes: map[string][]spaceNet{}, others: map[place][]quietDevice{},
	}}
	for _, one := range []struct {
		what string
		read func(ctx context.Context) error
	}{
		{"the ports", l.ports}, {"the networks", l.networks}, {"the devices", l.devices}, {"the forwarding tables", l.tables}, {"the ports without anybody in it", l.quiet}, {"the Wi-Fi", l.wifi}, {"the addresses given out", l.scopes},
		{"the gateways", func(ctx context.Context) error { return loadGateways(ctx, q, orgID, now, l.in.pullInput) }},
		{"the eyes", func(ctx context.Context) error { return loadPulledEyes(ctx, q, orgID, sites, l.in.pullInput, nil) }},
		{"the eyes' own gateways", l.homes},
	} {
		if err := one.read(ctx); err != nil {
			return nil, fmt.Errorf("reading %s of a VLAN: %w", one.what, err)
		}
	}
	return l.in, nil
}

// sitesWithVLAN are all sites at which a switch has the VLAN, or somebody is in it, with the one that's asked for first.
func sitesWithVLAN(ctx context.Context, q db.Querier, orgID, siteID string, vlan int) ([]string, error) {
	rows, _ := q.Query(ctx, `SELECT DISTINCT d.site_id FROM infrastructure_devices d WHERE d.org_id = $1 AND `+inventory.InService("d")+` AND (d.site_id = $3
			OR EXISTS (SELECT 1 FROM infrastructure_vlans v WHERE v.org_id = $1 AND v.infrastructure_device_id = d.infrastructure_device_id AND v.vlan = $2)
			OR EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = d.infrastructure_device_id AND ($2 = ANY (i.tagged_vlans) OR $2 = ANY (i.untagged_vlans) OR i.pvid = $2))
			OR EXISTS (SELECT 1 FROM locations l WHERE l.org_id = $1 AND l.infrastructure_device_id = d.infrastructure_device_id AND l.vlan = $2 AND l.current)) ORDER BY 1`, orgID, vlan, siteID)
	sites, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("looking for the sites of a VLAN: %w", err)
	}
	sites = slices.DeleteFunc(sites, func(id string) bool { return id == siteID })
	if siteID != "" {
		sites = append([]string{siteID}, sites...)
	}
	if len(sites) == 0 {
		return nil, errNotInVLAN
	}
	return sites, nil
}

func (l *vlanLoader) ports(ctx context.Context) error {
	rows, _ := l.q.Query(ctx, `SELECT i.infrastructure_device_id, i.name, i.admin_status NOT IN ('up', '') OR i.oper_status NOT IN ('up', 'unknown', ''), coalesce(i.mlag_id, 0), i.physical,
			i.tagged_vlans || i.untagged_vlans <> '{}', $3 = ANY (i.tagged_vlans), $3 = ANY (i.untagged_vlans) OR coalesce(i.pvid = $3, false)
		FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($2)`, l.org, l.ids, l.vlan)
	var id, name string
	var state portState
	var tagged, untagged bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &state.down, &state.mlag, &state.physical, &state.read, &tagged, &untagged}, func() error {
		s, at := state, place{"d-" + id, name}
		if s.vlans = map[int]bool{}; tagged || untagged {
			s.vlans[l.vlan] = true
		}
		l.in.states[at] = s
		if untagged {
			l.in.untagged[at] = true
		} else if tagged {
			l.in.tagged[at] = true
		}
		return nil
	}); err != nil {
		return err
	}
	rows, _ = l.q.Query(ctx, `SELECT infrastructure_device_id, address_space_id FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)`, l.org, l.ids)
	var space string
	if _, err := pgx.ForEachRow(rows, []any{&id, &space}, func() error { l.in.spaces["d-"+id] = space; return nil }); err != nil {
		return err
	}
	rows, _ = l.q.Query(ctx, `SELECT infrastructure_device_id, name FROM infrastructure_vlans WHERE org_id = $1 AND infrastructure_device_id = ANY ($2) AND vlan = $3`, l.org, l.ids, l.vlan)
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { l.in.vlans[id] = map[int]string{l.vlan: name}; return nil }); err != nil {
		return err
	}
	rows, _ = l.q.Query(ctx, `SELECT DISTINCT device_id FROM device_tags WHERE org_id = $1 AND lower(tag) = $2`, l.org, criticalTag)
	if _, err := pgx.ForEachRow(rows, []any{&id}, func() error { l.in.critical[id] = true; return nil }); err != nil {
		return err
	}
	// Where something is that nobody reads, all VLANs of the port count: it keeps the others.
	var nodes, names []string
	for _, t := range l.in.talkers {
		if t.current && t.remote == "" && t.by.GetEye() == nil {
			nodes, names = append(nodes, t.device), append(names, t.port)
		}
	}
	var vlans []int
	rows, _ = l.q.Query(ctx, `SELECT DISTINCT i.infrastructure_device_id, i.name, i.tagged_vlans || i.untagged_vlans || coalesce(i.pvid, 0) FROM unnest($2::text[], $3::text[]) p (node, port)
		JOIN infrastructure_interfaces o ON o.org_id = $1 AND o.infrastructure_device_id = p.node AND o.name = p.port JOIN infrastructure_interfaces i ON i.org_id = $1 AND i.infrastructure_device_id = p.node AND i.name IN (o.name, o.lag)`, l.org, nodes, names)
	_, err := pgx.ForEachRow(rows, []any{&id, &name, &vlans}, func() error {
		for _, v := range vlans {
			l.in.states[place{"d-" + id, name}].vlans[v] = true
		}
		return nil
	})
	return err
}

// networks reads which networks there are, which are those of each VLAN, and where the default routes lead.
func (l *vlanLoader) networks(ctx context.Context) error {
	rows, _ := l.q.Query(ctx, `SELECT DISTINCT address_space_id, cidr FROM ranges WHERE org_id = $1`, l.org)
	var err error
	if l.in.pullInput.networks, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (n spaceNet, err error) { return n, row.Scan(&n.space, &n.net) }); err != nil {
		return err
	}
	own, err := addressesInVLANs(ctx, l.q, l.org, "", "")
	if err != nil {
		return err
	}
	for vlan, all := range own {
		for _, a := range all {
			if node := "d-" + a.device; l.in.has(node) {
				l.in.networks[int(vlan)] = append(l.in.networks[int(vlan)], vlanNetwork{node, spaceNet{a.space, netip.PrefixFrom(a.address.Addr().Unmap(), a.address.Bits())}})
			}
		}
	}
	rows, _ = l.q.Query(ctx, `SELECT a.infrastructure_device_id, a.address_space_id, a.ip, a.prefix_length FROM (`+listedOrNamed+`) a
		WHERE a.org_id = $1 AND a.infrastructure_device_id = ANY ($2) AND a.prefix_length > 0 AND NOT a.ip <<= 'fe80::/10' AND NOT a.ip <<= '169.254.0.0/16' AND NOT a.ip <<= '127.0.0.0/8' ORDER BY 1, 2, 3`, l.org, l.ids)
	var id string
	var a spaceAddress
	var bits int
	if _, err := pgx.ForEachRow(rows, []any{&id, &a.space, &a.ip, &bits}, func() error {
		if ip := a.ip.Unmap(); bits <= ip.BitLen() {
			l.in.addresses["d-"+id] = append(l.in.addresses["d-"+id], spaceNet{a.space, netip.PrefixFrom(ip, bits)})
		}
		return nil
	}); err != nil {
		return err
	}
	// One that's gone is kept for a while, so only those count that were there when the router was last read.
	rows, _ = l.q.Query(ctx, `SELECT r.infrastructure_device_id, r.address_space_id, r.next_hop FROM infrastructure_default_routes r JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
		WHERE r.org_id = $1 AND r.infrastructure_device_id = ANY ($2) AND r.last_seen::date >= t.answered_at::date AND NOT host(r.next_hop) IN ('0.0.0.0', '::') ORDER BY 1, 2, 3`, l.org, l.ids)
	_, err = pgx.ForEachRow(rows, []any{&id, &a.space, &a.ip}, func() error {
		l.in.nextHops["d-"+id] = append(l.in.nextHops["d-"+id], spaceAddress{a.space, a.ip.Unmap()})
		return nil
	})
	return err
}

// vlanPrefixes keeps the two arrays zipped for unnest. A prefix may recur in another address space.
func vlanPrefixes(networks []vlanNetwork) ([]string, []netip.Prefix) {
	spaces, nets := []string{}, []netip.Prefix{}
	seen := map[spaceNet]bool{}
	for _, n := range networks {
		key := spaceNet{n.space, n.net.Masked()}
		if !seen[key] {
			seen[key] = true
			spaces, nets = append(spaces, key.space), append(nets, key.net)
		}
	}
	return spaces, nets
}

// devices reads who is in the VLAN, or has an address in its networks, and everything else that those are connected to.
func (l *vlanLoader) devices(ctx context.Context) error {
	spaces, nets := vlanPrefixes(l.in.networks[l.vlan])
	rows, _ := l.q.Query(ctx, `SELECT DISTINCT m.device_id FROM infrastructure_devices i JOIN locations l ON l.org_id = i.org_id AND l.infrastructure_device_id = i.infrastructure_device_id
			JOIN LATERAL (SELECT device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = l.mac AND m.address_space_id IN ('', i.address_space_id) ORDER BY m.address_space_id DESC LIMIT 1) m ON true
			WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($2) AND l.vlan = $3
		UNION SELECT b.device_id FROM unnest($4::text[], $5::cidr[]) n (space, net) JOIN bindings b ON b.org_id = $1 AND b.address_space_id = n.space AND b.ip <<= n.net AND b.closed_at IS NULL AND b.device_id IS NOT NULL`,
		l.org, l.ids, l.vlan, spaces, nets)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if err := l.loadDevices(ctx, ids); err != nil {
		return err
	}
	// A different site may lack a router interface for the same VLAN. Load
	// missing bindings once for all inferred prefixes, never once per host.
	p := newPuller(l.in.pullInput)
	p.findNetworks()
	p.findVLANs(p.connections())
	explicit := map[spaceNet]bool{}
	for i, n := range nets {
		explicit[spaceNet{spaces[i], n}] = true
	}
	var inferred []vlanNetwork
	for at, n := range p.vlans {
		if at.vlan == l.vlan && !explicit[n] {
			inferred = append(inferred, vlanNetwork{spaceNet: n})
		}
	}
	if len(inferred) == 0 {
		return nil
	}
	spaces, nets = vlanPrefixes(inferred)
	rows, _ = l.q.Query(ctx, `SELECT DISTINCT b.device_id FROM unnest($2::text[], $3::cidr[]) n (space, net)
		JOIN bindings b ON b.org_id = $1 AND b.address_space_id = n.space AND b.ip <<= n.net
		WHERE b.closed_at IS NULL AND b.device_id IS NOT NULL AND NOT (b.device_id = ANY ($4)) ORDER BY 1`, l.org, spaces, nets, ids)
	extra, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(extra) == 0 {
		return err
	}
	return l.loadDevices(ctx, extra)
}

func (l *vlanLoader) loadDevices(ctx context.Context, ids []string) error {
	at := map[deviceMAC]heldAddresses{}
	all := l.in.held
	var of deviceMAC
	var a spaceAddress
	var seen bool
	rows, _ := l.q.Query(ctx, `SELECT b.device_id, coalesce(b.mac::text, ''), b.address_space_id, b.ip, `+notOnlyRouters+` FROM bindings b WHERE b.org_id = $1 AND b.device_id = ANY ($3) AND b.closed_at IS NULL ORDER BY b.address_space_id, b.ip`, l.org, l.now, ids)
	if _, err := pgx.ForEachRow(rows, []any{&of.device, &of.mac, &a.space, &a.ip, &seen}, func() error {
		one := spaceAddress{a.space, a.ip.Unmap()}
		if one.ip.IsLinkLocalUnicast() {
			return nil
		}
		held := at[of]
		held.list, held.seen = append(held.list, one), held.seen || seen
		at[of], all[of.device] = held, append(all[of.device], one)
		if seen {
			l.in.seen[of.device] = append(l.in.seen[of.device], one)
		}
		return nil
	}); err != nil {
		return err
	}
	placed := map[string]bool{}
	var x pulledMAC
	var mac string
	rows, _ = l.q.Query(ctx, `SELECT m.device_id, l.mac::text, l.infrastructure_device_id, l.port, l.vlan, NOT l.current FROM device_macs m JOIN locations l ON l.org_id = $1 AND l.mac = m.mac
		JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = l.infrastructure_device_id AND m.address_space_id IN ('', i.address_space_id)
		WHERE m.org_id = $1 AND m.device_id = ANY ($2) AND l.infrastructure_device_id = ANY ($3) ORDER BY 1, 3, 4, 2, 5`, l.org, ids, l.ids)
	if _, err := pgx.ForEachRow(rows, []any{&x.device, &mac, &x.at.node, &x.at.port, &x.vlan, &x.quiet}, func() error {
		one := x
		one.at.node, one.addresses = "d-"+x.at.node, at[deviceMAC{x.device, mac}].list
		if x.quiet && len(one.addresses) == 0 {
			return nil
		}
		placed[x.device] = true
		l.in.macs = append(l.in.macs, one)
		return nil
	}); err != nil {
		return err
	}
	var id, site, kind string
	var known, foreign, active bool
	rows, _ = l.q.Query(ctx, `SELECT d.device_id, coalesce(d.site_id, ''), d.known, `+inventory.Stranger+`, d.status = 'active' AND d.kind IN ('mac', 'provisional'), coalesce((SELECT t.type FROM device_types_now t WHERE t.org_id = $1 AND t.device_id = d.device_id), '')
		FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2) ORDER BY 1`, l.org, ids)
	_, err := pgx.ForEachRow(rows, []any{&id, &site, &known, &foreign, &active, &kind}, func() error {
		l.in.owners[id], l.in.types[id] = pulledDevice{critical: l.in.critical[id], known: known}, kind
		l.in.phones[id] = slices.Contains(startsInDataVLAN, kind)
		if !placed[id] && active {
			l.in.placeless = append(l.in.placeless, pulledMAC{device: id, addresses: all[id], foreign: foreign, site: site})
		}
		return nil
	})
	return err
}

// tables reads on which cables anybody is heard in the VLAN, though the switch doesn't list it there. Every switch on the way has everybody in its table,
// so it doesn't ask about any other port, and not who that is.
func (l *vlanLoader) tables(ctx context.Context) error {
	for _, x := range l.in.macs {
		if x.vlan == l.vlan && !x.quiet {
			l.heardAt(x.at, x.device)
		}
	}
	lag, lists, cables := map[place]string{}, map[place]bool{}, map[place]bool{}
	for _, p := range l.in.ports {
		if p.lag != "" {
			lag[place{p.device, p.name}] = p.lag
		}
	}
	whole := func(device, port string) place { return place{device, or(lag[place{device, port}], port)} }
	for at, s := range l.in.states {
		if one := whole(strings.TrimPrefix(at.node, "d-"), at.port); s.vlans[l.vlan] {
			lists[one] = true
		}
	}
	for _, t := range l.in.talkers {
		cables[whole(t.device, t.port)], cables[whole(t.remote, t.remotePort)] = true, true
	}
	for _, c := range l.in.carries {
		cables[whole(c.device, c.port)] = true
	}
	var nodes, ports, some []string
	for at := range l.in.states {
		if id := strings.TrimPrefix(at.node, "d-"); cables[whole(id, at.port)] && !lists[whole(id, at.port)] {
			nodes, ports = append(nodes, id), append(ports, at.port)
			if !slices.Contains(some, id) {
				some = append(some, id)
			}
		}
	}
	if len(nodes) > 0 {
		rows, _ := l.q.Query(ctx, `SELECT r.infrastructure_device_id, r.port FROM (SELECT DISTINCT infrastructure_device_id, port FROM forwarding_runs WHERE org_id = $1 AND vlan = $2 AND last_at IS NULL AND infrastructure_device_id = ANY ($3)) r
			JOIN unnest($4::text[], $5::text[]) p (node, port) ON p.node = r.infrastructure_device_id AND p.port = r.port`, l.org, l.vlan, some, nodes, ports)
		var id, port string
		if _, err := pgx.ForEachRow(rows, []any{&id, &port}, func() error {
			at := whole(id, port)
			l.heardAt(place{"d-" + at.node, at.port}, "")
			return nil
		}); err != nil {
			return err
		}
	}
	l.in.hear = func(ends ...place) error { return l.whoIsOn(ctx, ends) }
	return nil
}

func (l *vlanLoader) heardAt(at place, device string) {
	if l.in.heard[at] == nil {
		l.in.heard[at] = map[string]bool{}
	}
	l.in.heard[at][device] = true
}

// whoIsOn reads whom the switches have on some ports in the VLAN.
func (l *vlanLoader) whoIsOn(ctx context.Context, ends []place) error {
	for _, at := range ends {
		if at.port == "" || !strings.HasPrefix(at.node, "d-") {
			continue
		}
		rows, _ := l.q.Query(ctx, `SELECT DISTINCT coalesce(m.device_id, '') FROM infrastructure_interfaces i JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = $2 AND r.port = i.name AND r.vlan = $4 AND r.last_at IS NULL
			LEFT JOIN device_macs m ON m.org_id = $1 AND m.mac = r.mac WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND (i.name = $3 OR i.lag = $3)`, l.org, strings.TrimPrefix(at.node, "d-"), at.port, l.vlan)
		all, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("reading who is on a port in a VLAN: %w", err)
		}
		for _, id := range all {
			l.heardAt(at, id)
		}
		if len(all) > 0 && !slices.Contains(all, "") {
			delete(l.in.heard[at], "")
		}
	}
	return nil
}

// quiet reads who else is on ports that have the VLAN tagged.
func (l *vlanLoader) quiet(ctx context.Context) error {
	var nodes, ports []string
	for at := range l.in.tagged {
		if s := l.in.states[at]; !s.down && len(l.in.heard[at]) == 0 {
			nodes, ports = append(nodes, strings.TrimPrefix(at.node, "d-")), append(ports, at.port)
		}
	}
	rows, _ := l.q.Query(ctx, `SELECT l.infrastructure_device_id, l.port, m.device_id, count(DISTINCT l.vlan), coalesce(min(t.type), '') FROM unnest($2::text[], $3::text[]) p (node, port)
		JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = p.node AND l.port = p.port AND l.current JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac
		LEFT JOIN device_types_now t ON t.org_id = $1 AND t.device_id = m.device_id
		WHERE NOT EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = m.device_id)
		GROUP BY 1, 2, 3 ORDER BY 1, 2, 3`, l.org, nodes, ports)
	var at place
	var one quietDevice
	var kind string
	_, err := pgx.ForEachRow(rows, []any{&at.node, &at.port, &one.id, &one.vlans, &kind}, func() error {
		if k := kindOfType[kind]; slices.Contains(startsInDataVLAN, kind) || k == apiv1.TopologyNode_KIND_SWITCH || k == apiv1.TopologyNode_KIND_ACCESS_POINT {
			return nil
		}
		port := place{"d-" + at.node, at.port}
		l.in.others[port], l.in.types[one.id] = append(l.in.others[port], one), kind
		return nil
	})
	return err
}

func (l *vlanLoader) wifi(ctx context.Context) error {
	rows, _ := l.q.Query(ctx, `SELECT site_id, name FROM wifi_names WHERE org_id = $1 AND vlan = $2 UNION SELECT site_id, name FROM wifi_learned WHERE org_id = $1 AND vlan = $2 ORDER BY 1, 2`, l.org, l.vlan)
	var err error
	if l.in.wifi, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (w vlanWifi, err error) { return w, row.Scan(&w.site, &w.name) }); err != nil || len(l.in.wifi) == 0 {
		return err
	}
	rows, _ = l.q.Query(ctx, `SELECT x.id, w.names FROM unnest($2::text[]) x (id) CROSS JOIN LATERAL wifi_of($1, x.id, '') w WHERE w.complete AND w.names IS NOT NULL`, l.org, l.ids)
	var id string
	var names []string
	_, err = pgx.ForEachRow(rows, []any{&id, &names}, func() error { l.in.tellsWifi["d-"+id] = slices.Clone(names); return nil })
	return err
}

func (l *vlanLoader) scopes(ctx context.Context) error {
	rows, _ := l.q.Query(ctx, `SELECT s.address_space_id, c.network, max(c.in_use) FROM dhcp_scopes c JOIN lease_servers s USING (org_id, server_id)
		WHERE c.org_id = $1 AND c.active AND s.removed_at IS NULL AND s.key_hash IS NOT NULL AND c.read_at > $2 GROUP BY 1, 2 ORDER BY 1, 2`, l.org, l.now.Add(-leases.HeardFor))
	var err error
	l.in.scopes, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (s vlanScope, err error) { return s, row.Scan(&s.space, &s.net, &s.inUse) })
	return err
}

// homes reads in which networks each eye has a gateway of its own. That's where it reaches everything else.
func (l *vlanLoader) homes(ctx context.Context) error {
	rows, _ := l.q.Query(ctx, `SELECT DISTINCT g.eye_id, r.address_space_id, r.cidr FROM eye_gateways g JOIN ranges r ON r.org_id = g.org_id AND r.eye_id = g.eye_id AND r.interface = g.interface AND r.kind = 'attached' AND g.ip << r.cidr
		WHERE g.org_id = $1 ORDER BY 1, 2, 3`, l.org)
	var id string
	var n spaceNet
	_, err := pgx.ForEachRow(rows, []any{&id, &n.space, &n.net}, func() error { l.in.homes[id] = append(l.in.homes[id], n); return nil })
	return err
}
