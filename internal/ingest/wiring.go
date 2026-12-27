package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// inService is true for a row of the table x that's about a polled device in service. What's kept of the others is
// history, and says nothing about how things are wired now. Those in service are network.devices.
func inService(x string) string {
	return `EXISTS (SELECT 1 FROM infrastructure_devices sd WHERE sd.org_id = ` + x + `.org_id AND sd.infrastructure_device_id = ` + x + `.infrastructure_device_id AND ` + inventory.InService("sd") + `)`
}

// lead is what people know of a port that leads on to something.
type lead struct {
	// told says that they've been told, or that it was like that when the switch was first read. unread says that it leads to
	// something that nobody reads, by what they know, and not only to a switch that's read.
	told, unread bool
	// since is when it began to look as if there's a certain switch that's read, and checked when that one was read since then
	// without naming the port. Both are zero if nobody waits for that.
	since, checked time.Time
	// seenAt is when it was found to lead on, or when the port got its link since. quietAt is since when what they've been told of
	// isn't there. That has to last, or somebody could have them told again and again.
	seenAt, quietAt time.Time
}

// interfaceState is what's stored of a port that has to do with how things are wired.
type interfaceState struct {
	device string
	port   topology.Port
	was    topology.Assignment
	// twin is the LAG of another switch that's one with this one, or nothing.
	twin topology.Place
	// foreign says that its MAC address is some other device's.
	foreign bool
	// looked says that somebody has found out already whether it leads on to something.
	looked bool
	crowd  topology.Crowd
	// before is the crowd's state before this look.
	before topology.CrowdState
	lead   lead
	// hasLink says that the switch tells whether the port has a link, linkUp that it has one, and linkSince is when that last
	// changed. Zero: it hasn't since the switch was first read, or started.
	hasLink, linkUp bool
	linkSince       time.Time
	// The aggregate can have stayed up across several changes of its members.
	lagUp    *bool
	lagSince time.Time
	// readBefore is when the switch's interfaces were read before the last time.
	readBefore time.Time
	// blocked says that spanning tree lets nothing through, and forwards is since when it does. Zero: nobody knows, or it always has.
	blocked  bool
	forwards time.Time
}

// linkedAt is since when the port has the link that it has now. Zero: nobody knows, or it hasn't.
func (x *interfaceState) linkedAt() time.Time {
	if !x.linkUp {
		return time.Time{}
	}
	return x.linkSince
}

// tablesRead is when a device's tables were last read in full, and when its first cycle ended.
// interfacesBefore is the reading of the interfaces before the last one.
type tablesRead struct{ interfaces, neighbors, forwarding, baselineUntil, interfacesBefore time.Time }

// linksKept is for how long it counts whether a port has a link, if a switch's interfaces aren't read any more.
const linksKept = 24 * time.Hour

func (r tablesRead) baseline(at time.Time) bool {
	return r.baselineUntil.IsZero() || !at.After(r.baselineUntil)
}

// span is a stretch of time.
type span struct{ from, until time.Time }

// accessPoint is a phone or an access point that announces itself on a port, and since when.
type accessPoint struct {
	port  string
	since time.Time
}

// neighborState is what's stored of a neighbor.
type neighborState struct {
	device string
	topology.Neighbor
	portMAC    identity.MAC
	first      time.Time
	last       time.Time
	current    bool
	remote     string
	remotePort string
	// forwards says that it's a switch, by what it announces: it forwards, and isn't a phone or an access point, which
	// access is for.
	forwards, access bool
}

// wiringOf is all that rewire reads about some devices, as one value, to see whether a reading has changed any of it. It has whole rows,
// so that what's added to them counts too. Only the moments of the last readings are left out, except for whether there was one, and
// whether what goes by them still holds. How much power a neighbor asks for can change all the time, and says nothing about cables.
func (s *switches) wiringOf(ctx context.Context, devices []string) (string, error) {
	var sum string
	if err := s.QueryRow(ctx, `SELECT coalesce(md5(string_agg(x.line, E'\n' ORDER BY x.line)), '') FROM (
			SELECT 'device ' || to_jsonb(t)::text FROM infrastructure_devices t WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)
			UNION ALL SELECT concat_ws(' ', 'state', to_jsonb(t) - '{system_at,interfaces_at,addresses_at,neighbors_at,forwarding_at,answered_at,read_here_at,read_here_days,interfaces_before,addresses_before,neighbors_before,units_at,stp_read_at,stp_checked_at,stp_topology_changed_at,stp_topology_changes,location,contact}'::text[],
				system_at IS NULL, interfaces_at IS NULL, addresses_at IS NULL, neighbors_at IS NULL, forwarding_at IS NULL, stp_checked_at IS NOT DISTINCT FROM interfaces_at,
				greatest(neighbors_at, forwarding_at) - interfaces_at > $3::interval) FROM infrastructure_state t WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)
			UNION ALL SELECT 'interface ' || to_jsonb(t)::text FROM infrastructure_interfaces t WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)
			UNION ALL SELECT 'port ' || (to_jsonb(t) - 'last_change')::text FROM port_states t WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)
			UNION ALL SELECT 'tree ' || to_jsonb(t)::text FROM stp_port_states t WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)
			UNION ALL SELECT 'neighbor ' || ((to_jsonb(t) - 'last_seen') #- '{med,power}')::text FROM infrastructure_neighbors t WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)
			UNION ALL SELECT 'address ' || to_jsonb(t)::text FROM infrastructure_addresses t WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)) x (line)`,
		s.org, devices, linksKept).Scan(&sum); err != nil {
		return "", fmt.Errorf("ingest: comparing what a switch says about how it's wired: %w", err)
	}
	return sum, nil
}

// rewire works out how the polled devices are connected, from all that's stored of them, and
// what each of their ports is by that. It notes the ports that are something else than before.
func (s *switches) rewire(ctx context.Context) error {
	switches, index := make([]topology.Switch, len(s.net.devices)), map[string]int{}
	identities := make([]topology.Identity, len(s.net.devices))
	for i, d := range s.net.devices {
		index[d.ID] = i
		switches[i] = topology.Switch{Device: d.ID, Overrides: map[string]topology.Role{}, Carries: map[string][]string{}, Crowded: map[string]bool{}}
		identities[i] = topology.Identity{Device: d.ID, Name: d.Name, Given: d.Name, Addresses: []identity.AddrKey{{Space: identity.SpaceID(d.Space), IP: d.Address}}, Spaces: d.spaces()}
	}
	interfaces, err := s.loadInterfaces(ctx)
	if err != nil {
		return err
	}
	// Somebody can have brought a device back into service since the devices were loaded. It isn't one of these, and its
	// ports aren't another one's. The next reading has it.
	interfaces = slices.DeleteFunc(interfaces, func(x interfaceState) bool { _, ok := index[x.device]; return !ok })
	owners := map[identity.MAC]string{}
	for _, x := range interfaces {
		i := index[x.device]
		switches[i].Ports = append(switches[i].Ports, x.port)
		if x.port.MAC.IsZero() {
			continue
		}
		if x.foreign {
			identities[i].Listed = append(identities[i].Listed, x.port.MAC)
			continue
		}
		identities[i].MACs = append(identities[i].MACs, x.port.MAC)
		if o, taken := owners[x.port.MAC]; taken && o != x.device {
			owners[x.port.MAC] = "several"
		} else {
			owners[x.port.MAC] = x.device
		}
	}
	s.owners = owners
	s.deviceMACs = nil
	clear(s.neighborLinks)
	for i := range identities {
		identities[i].Ports = switches[i].Ports
	}
	if err := s.loadStates(ctx, index, switches, identities); err != nil {
		return err
	}
	for i := range interfaces {
		x := &interfaces[i]
		if read := s.read[x.device]; latestOf(read.neighbors, read.forwarding).Sub(read.interfaces) > linksKept {
			x.hasLink, x.linkUp, x.linkSince = false, false, time.Time{}
		}
		x.readBefore = s.read[x.device].interfacesBefore
	}
	shared := topology.Shared(switches)
	if err := s.rememberLAGs(ctx, linkLAGs(interfaces, shared)); err != nil {
		return err
	}
	if err := s.lookForCrowds(ctx, interfaces, shared); err != nil {
		return err
	}
	for _, x := range interfaces {
		// A crowd that was cut off for a moment stays one until it's clear.
		if x.crowd.State == topology.IsCrowd || x.crowd.State == topology.MaybeCrowd && x.was.ByCrowd {
			switches[index[x.device]].Crowded[x.port.Name] = true
		}
	}
	if err := s.loadLinks(ctx, index, switches, topology.NewResolver(identities)); err != nil {
		return err
	}
	s.leaveOutdated(switches, interfaces)
	if err := s.loadCarried(ctx, index, switches); err != nil {
		return err
	}
	if err := s.loadAccessPoints(ctx, index, switches); err != nil {
		return err
	}

	s.wiring = topology.Wire(switches)
	for _, x := range interfaces {
		at, is := topology.Place{Device: x.device, Port: x.port.Name}, s.wiring.Assigned(x.device, x.port.Name)
		if is.Said && (is.Device != x.was.Device || x.was.Reason != topology.ByNeighbor) && s.longSaid[saidThere{at, is.Device}] {
			s.recognized[at] = true
		}
	}
	for on := range s.sharedSince {
		if !s.wiring.Assigned(on.Device, on.Port).ByCrowd {
			delete(s.sharedSince, on)
			continue
		}
		for _, part := range s.wiring.Parts(on) {
			s.ports[part] = true
		}
	}
	// Of a LAG that two switches share, hosts are at the one place that stands for both.
	for at := range maps.Clone(s.resolved) {
		s.resolved[s.wiring.Place(at.Device, at.Port)] = true
	}
	for at, when := range maps.Clone(s.passed) {
		s.passed[s.wiring.Place(at.Device, at.Port)] = when
	}
	// What was known of a port before, or of the LAG that it's in. One that has just become a LAG knows nothing itself.
	type known struct {
		lead
		looked, byPerson bool
		crowd            topology.Crowd // since when it has many devices, and since when that's clear
		linkUp           bool
		linkSince        time.Time
	}
	type remoteLink struct{ from, to string }
	linksTo := map[remoteLink]map[topology.Place]bool{}
	before := map[topology.Place]known{}
	var clearCrowdDev, clearCrowdPort []string
	for i := range interfaces { // two switches can share a LAG, and hosts are at the one that stands for both
		x := &interfaces[i]
		is := s.wiring.Assigned(x.device, x.port.Name)
		on := s.wiring.Place(x.device, x.port.Name)
		if is.Device != "" {
			k := remoteLink{x.device, is.Device}
			if linksTo[k] == nil {
				linksTo[k] = map[topology.Place]bool{}
			}
			linksTo[k][on] = true
		}
		// Many devices only leave it open where they are if there could be something in between.
		s.maybe[on] = s.maybe[on] || x.crowd.State == topology.MaybeCrowd && !is.Firm
		if is.Firm && x.before == topology.MaybeCrowd && x.crowd.State != topology.NoCrowd {
			s.resolved[on], s.passed[on] = true, span{x.crowd.Since, latestOf(x.crowd.Since, s.evidence.batch.Now)} // it was open until now
			if x.crowd.State == topology.MaybeCrowd {
				x.crowd = topology.Crowd{}
				clearCrowdDev, clearCrowdPort = append(clearCrowdDev, x.device), append(clearCrowdPort, x.port.Name)
			}
		}
		b := before[on]
		b.told, b.unread, b.looked = b.told || x.lead.told, b.unread || x.lead.unread, b.looked || x.looked
		b.byPerson = b.byPerson || is.Reason == topology.Overridden || x.was.Reason == topology.Overridden
		if b.since.IsZero() || !x.lead.since.IsZero() && x.lead.since.Before(b.since) {
			b.since, b.checked = x.lead.since, x.lead.checked
		}
		b.seenAt = latestOf(b.seenAt, x.lead.seenAt)
		if b.quietAt.IsZero() || !x.lead.quietAt.IsZero() && x.lead.quietAt.Before(b.quietAt) {
			b.quietAt = x.lead.quietAt
		}
		b.linkUp, b.linkSince = b.linkUp || x.linkUp, latestOf(b.linkSince, x.linkSince)
		if x.crowd.State == topology.IsCrowd {
			b.crowd.Since, b.crowd.Sure = latestOf(b.crowd.Since, x.crowd.Since), latestOf(b.crowd.Sure, x.crowd.Sure)
		}
		before[on] = b
	}
	if len(clearCrowdPort) > 0 {
		if _, err := s.Exec(ctx, `UPDATE infrastructure_interfaces i SET crowd = '', crowd_at = NULL, crowd_sure_at = NULL FROM unnest($2::text[], $3::text[]) AS n (device, port)
			WHERE i.org_id = $1 AND i.infrastructure_device_id = n.device AND i.name = n.port`, s.org, clearCrowdDev, clearCrowdPort); err != nil {
			return fmt.Errorf("ingest: clearing open crowds on firm ports: %w", err)
		}
	}
	var news []portNews
	leading := map[topology.Place]lead{}
	s.leadsAt = map[topology.Place]time.Time{}
	for _, x := range interfaces {
		on := s.wiring.Place(x.device, x.port.Name)
		if _, done := leading[on]; done {
			continue
		}
		is := s.wiring.Assigned(x.device, x.port.Name)
		b := before[on]
		peers := linksTo[remoteLink{on.Device, is.Device}]
		elsewhere := len(peers) > 1 || len(peers) == 1 && !peers[on]
		toDevice := ""
		if i, ok := index[is.Device]; ok {
			toDevice = s.net.devices[i].Device
		}
		now, n, err := s.leads(ctx, on, is, toDevice, elsewhere, b.lead, b.looked && !b.byPerson, b.crowd, b.linkUp, b.linkSince)
		if err != nil {
			return err
		}
		s.leadsAt[on] = now.seenAt
		if leading[on] = now; n != nil {
			news = append(news, *n)
		}
	}
	// Remember both ends for readers that don't have the wiring.
	twins := map[topology.Place]topology.Place{}
	for at, on := range shared {
		if at != on {
			twins[at], twins[on] = on, at
		}
	}
	paired := false
	for _, x := range interfaces {
		p := s.devices[x.device]
		paired = paired || p != nil && p.rewired && x.port.MLAG != 0
	}
	var devices, ports, roles, reasons []string
	var leads []*string
	var leadsOn []*bool
	var byCrowd []bool
	var toldAll, unreadAll []bool
	var twinDevices, twinPorts []string
	var sinceAll, checkedAll, seenAll, quietAll []*time.Time
	for _, x := range interfaces {
		if paired && x.port.MLAG != 0 {
			s.ports[topology.Place{Device: x.device, Port: x.port.Name}] = true
		}
		is := s.wiring.Assigned(x.device, x.port.Name)
		x.was.Firm, x.was.Unread, x.was.Said = is.Firm, is.Unread, is.Said // those aren't stored
		at, on := topology.Place{Device: x.device, Port: x.port.Name}, s.wiring.Place(x.device, x.port.Name)
		if p := s.devices[x.device]; s.resolved[at] || p != nil && p.enrolled {
			s.ports[at], s.resolved[on] = true, true
			s.placed[on] = s.placed[on] || p != nil && p.enrolled
		}
		// Without a look at the neighbors and at who's there, nobody knows. Whichever comes first, the other one makes it a look.
		read := s.forwarded[x.device] || x.was.Role == topology.Unknown && !s.read[x.device].forwarding.IsZero()
		looked := x.looked || is.LeadsOn || read && !switches[index[x.device]].LinksRead.IsZero()
		now := leading[on]
		if is == x.was && looked == x.looked && now == x.lead && twins[at] == x.twin {
			continue
		}
		if twins[at] != x.twin {
			s.ports[at] = true // of the two ends, one stands for both now, or doesn't any more
		}
		if is.Role != x.was.Role {
			s.ports[at] = true
			// Until now, nobody could tell where the hosts there are, so nobody has heard of those who came.
			if x.was.Role == topology.Unknown && is.Role == topology.Edge {
				s.resolved[on], s.placed[on] = true, true
			}
		}
		if is.LeadsOn != x.was.LeadsOn || is.ByCrowd != x.was.ByCrowd {
			s.relabeled[at] = true // its hosts are at it now, or behind it
		}
		byPerson := is.Reason == topology.Overridden || x.was.Reason == topology.Overridden
		if x.was.LeadsOn && !is.LeadsOn && (byPerson || is.Firm) {
			if err := s.wereThereAllAlong(ctx, &x, byPerson); err != nil {
				return err
			}
		}
		var to *string
		if is.Device != "" {
			to = &is.Device
		}
		leadsOn, byCrowd = append(leadsOn, nil), append(byCrowd, is.ByCrowd)
		if looked {
			leadsOn[len(leadsOn)-1] = &is.LeadsOn
		}
		toldAll, unreadAll = append(toldAll, now.told), append(unreadAll, now.unread)
		sinceAll, checkedAll = append(sinceAll, nilOr(now.since)), append(checkedAll, nilOr(now.checked))
		seenAll, quietAll = append(seenAll, nilOr(now.seenAt)), append(quietAll, nilOr(now.quietAt))
		twinDevices, twinPorts = append(twinDevices, twins[at].Device), append(twinPorts, twins[at].Port)
		devices, ports = append(devices, x.device), append(ports, x.port.Name)
		roles, reasons, leads = append(roles, string(is.Role)), append(reasons, string(is.Reason)), append(leads, to)
	}
	// Locations are kept at one end. The forwarding runs that let us settle them can be on either end,
	// including the one that wasn't read this time.
	for other, on := range shared {
		if other == on || !s.resolved[on] {
			continue
		}
		s.resolved[other], s.placed[other] = true, s.placed[on]
		if when, ok := s.passed[on]; ok {
			s.passed[other] = when
		}
		for _, p := range s.wiring.Parts(on) {
			s.ports[p] = true
		}
	}
	if err := s.resolveSTPRoots(ctx); err != nil {
		return err
	}
	if len(ports) == 0 {
		return s.announcePorts(ctx, news)
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_interfaces i SET role = n.role, role_reason = n.reason, leads_to = n.leads_to, leads_on = n.leads_on, by_crowd = n.by_crowd,
			leads_told = n.told, leads_unread = n.unread, leads_since = n.since, leads_checked = n.checked, leads_seen_at = n.seen_at, leads_quiet_at = n.quiet_at,
			twin_device = nullif(n.twin_device, ''), twin_port = nullif(n.twin_port, '')
		FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::boolean[], $8::boolean[], $9::boolean[], $10::boolean[], $11::timestamptz[], $12::timestamptz[], $13::timestamptz[], $14::timestamptz[], $15::text[], $16::text[])
			AS n (device, port, role, reason, leads_to, leads_on, by_crowd, told, unread, since, checked, seen_at, quiet_at, twin_device, twin_port)
		WHERE i.org_id = $1 AND i.infrastructure_device_id = n.device AND i.name = n.port`, s.org, devices, ports, roles, reasons, leads, leadsOn, byCrowd, toldAll, unreadAll, sinceAll, checkedAll, seenAll, quietAll, twinDevices, twinPorts); err != nil {
		return fmt.Errorf("ingest: storing what ports are: %w", err)
	}
	return s.announcePorts(ctx, news)
}

// wereThereAllAlong notes that hosts were plugged in where they only seemed to be somewhere behind. A person says so, or what
// announces itself there turned out to be a phone or an access point. If that has taken the place of a switch, whoever was behind
// that still was. So it only goes for those who came after the port got its link, and if the phone was on it by then. If nobody
// knows about the link, or it was read before the neighbors, it's for those who came after the phone.
func (s *switches) wereThereAllAlong(ctx context.Context, x *interfaceState, byPerson bool) error {
	ports, times := []string{}, []time.Time{}
	for _, p := range s.wiring.Parts(topology.Place{Device: x.device, Port: x.port.Name}) {
		for _, a := range s.accessible[p.Device] {
			if a.port == p.Port {
				ports, times = append(ports, a.port), append(times, a.since)
			}
		}
	}
	read := s.read[x.device]
	known := x.hasLink && !read.interfaces.Before(read.neighbors.Add(-sameCycle))
	if _, err := s.Exec(ctx, `UPDATE locations l SET exact = true WHERE l.org_id = $1 AND l.infrastructure_device_id = $2 AND l.port = $3 AND l.exact IS DISTINCT FROM true
			AND ($4 OR l.current AND ($5::timestamptz IS NULL OR l.since >= $5) AND ($6 OR EXISTS (SELECT 1 FROM unnest($7::text[], $8::timestamptz[]) AS n (port, since) WHERE l.since >= n.since)))`,
		s.org, x.device, x.port.Name, byPerson, nilOr(x.linkSince), known && x.was.ByCrowd, ports, times); err != nil {
		return fmt.Errorf("ingest: noting who's on a port: %w", err)
	}
	return nil
}

// owner returns the polled device that has a MAC on one of its interfaces, or "".
func (s *switches) owner(m identity.MAC) string { return s.owners[m] }

func (s *switches) loadInterfaces(ctx context.Context) ([]interfaceState, error) {
	rows, _ := s.Query(ctx, `SELECT i.infrastructure_device_id, i.name, i.if_index, i.description, i.alias, i.if_type, i.mac, coalesce(i.lag, ''), coalesce(i.mlag_id, 0), i.role, i.role_reason, coalesce(i.leads_to, ''),
			i.leads_on, i.by_crowd, i.crowd, i.crowd_at, i.crowd_sure_at, i.leads_told, i.leads_unread, i.leads_since, i.leads_checked, i.leads_seen_at, i.leads_quiet_at, coalesce(i.twin_device, ''), coalesce(i.twin_port, ''),
			coalesce(t.link, ''), CASE t.link WHEN 'up' THEN t.link_after ELSE t.link_by END, i.lag_up, i.lag_since,
			coalesce(b.state IN ('blocking', 'listening', 'learning', 'broken') AND st.stp_checked_at = st.interfaces_at, false),
			CASE WHEN b.state = 'forwarding' AND b.since > b.first_read THEN b.since END,
			i.mac IS NOT NULL AND `+notItsOwn+`
		FROM infrastructure_interfaces i
		LEFT JOIN port_states t ON t.org_id = i.org_id AND t.infrastructure_device_id = i.infrastructure_device_id AND t.port = i.name
		LEFT JOIN infrastructure_state st ON st.org_id = i.org_id AND st.infrastructure_device_id = i.infrastructure_device_id
		LEFT JOIN stp_port_states b ON b.org_id = i.org_id AND b.infrastructure_device_id = i.infrastructure_device_id AND b.port = i.name AND b.missing_since IS NULL
		WHERE i.org_id = $1 AND `+inService("i")+` ORDER BY i.infrastructure_device_id COLLATE "C", i.if_index, i.name COLLATE "C"`, s.org)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x interfaceState, err error) {
		var mac net.HardwareAddr
		var leadsOn *bool
		var since, sure, link, leads, checked, seenAt, quietAt, lagSince, forwards *time.Time
		var linkState string
		err = row.Scan(&x.device, &x.port.Name, &x.port.IfIndex, &x.port.Description, &x.port.Alias, &x.port.Type, &mac, &x.port.LAG, &x.port.MLAG,
			(*string)(&x.was.Role), (*string)(&x.was.Reason), &x.was.Device, &leadsOn, &x.was.ByCrowd, (*string)(&x.crowd.State), &since, &sure, &x.lead.told, &x.lead.unread, &leads, &checked, &seenAt, &quietAt, &x.twin.Device, &x.twin.Port, &linkState, &link, &x.lagUp, &lagSince, &x.blocked, &forwards, &x.foreign)
		x.lagSince, x.forwards = zeroOr(lagSince), zeroOr(forwards)
		if x.looked = leadsOn != nil; x.looked {
			x.was.LeadsOn = *leadsOn
		}
		x.hasLink, x.linkUp, x.linkSince = linkState != "", linkState == "up", zeroOr(link)
		x.crowd.Since, x.crowd.Sure = zeroOr(since), zeroOr(sure)
		x.lead.since, x.lead.checked, x.lead.seenAt, x.lead.quietAt = zeroOr(leads), zeroOr(checked), zeroOr(seenAt), zeroOr(quietAt)
		x.port.MAC = macOf(mac)
		return x, err
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: loading the switches' ports: %w", err)
	}
	return list, nil
}

// linkLAGs says of LAGs whether they have a link, by their members. A LAG has one for as long as any of them does. What's at the
// other end can only be something else once every cable has been pulled. The oldest member
// is a starting estimate only. Members that restart in turn keep the aggregate's own time, as long as one of them has had its
// link since the reading before. If all of them got theirs after that, every cable can have been out at once.
// Shared LAGs have one link made up of both switches' members.
func linkLAGs(interfaces []interfaceState, shared map[topology.Place]topology.Place) []*interfaceState {
	type link struct {
		known, up bool
		since     time.Time
	}
	links, lasted := map[topology.Place]link{}, map[topology.Place]bool{}
	top := func(x *interfaceState) topology.Place {
		lag := topology.Place{Device: x.device, Port: cmp.Or(x.port.LAG, x.port.Name)}
		return cmp.Or(shared[lag], lag)
	}
	for i := range interfaces {
		x := &interfaces[i]
		if x.port.LAG == "" || !x.hasLink {
			continue
		}
		if x.linkUp && x.linkSince.Before(x.readBefore) {
			lasted[top(x)] = true
		}
		switch l := links[top(x)]; {
		case !l.known || x.linkUp && !l.up || x.linkUp == l.up && x.linkUp == x.linkSince.Before(l.since):
			links[top(x)] = link{true, x.linkUp, x.linkSince} // the oldest that there is, or the newest loss
		}
	}
	for i := range interfaces {
		x := &interfaces[i]
		at := top(x)
		if l, ok := links[at]; ok && lasted[at] && x.port.LAG == "" && x.lagUp != nil && *x.lagUp && l.up && x.lagSince.Before(l.since) {
			l.since = x.lagSince
			links[at] = l
		}
	}
	var changed []*interfaceState
	for i := range interfaces {
		x := &interfaces[i]
		if l, ok := links[top(x)]; ok {
			x.hasLink, x.linkUp, x.linkSince = l.known, l.up, l.since
			if x.port.LAG == "" && (x.lagUp == nil || *x.lagUp != l.up || !x.lagSince.Equal(l.since)) {
				changed = append(changed, x)
			}
		}
	}
	return changed
}

func (s *switches) rememberLAGs(ctx context.Context, changed []*interfaceState) error {
	if len(changed) == 0 {
		return nil
	}
	var devices, ports []string
	var up []bool
	var since []*time.Time
	for _, x := range changed {
		devices, ports = append(devices, x.device), append(ports, x.port.Name)
		up, since = append(up, x.linkUp), append(since, nilOr(x.linkSince))
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_interfaces i SET lag_up = n.up, lag_since = n.since
		FROM unnest($2::text[], $3::text[], $4::boolean[], $5::timestamptz[]) AS n(device, port, up, since)
		WHERE i.org_id = $1 AND i.infrastructure_device_id = n.device AND i.name = n.port`, s.org, devices, ports, up, since); err != nil {
		return fmt.Errorf("ingest: remembering when a LAG got its link: %w", err)
	}
	return nil
}

// lookForCrowds works out which ports have many devices, on the switches whose forwarding tables have just been read. It
// goes by all the readings that are kept, so it doesn't matter in which order they arrive. An uplink has a crowd for as long as it's
// one, so once that's known, nobody counts it again, and whatever it turns into later, everybody there is still behind something.
//
// Two switches that share a LAG each have some of the devices on it, so each counts what the other one has as well. shared is the
// place that stands for both.
func (s *switches) lookForCrowds(ctx context.Context, interfaces []interfaceState, shared map[topology.Place]topology.Place) error {
	top := func(x *interfaceState) topology.Place {
		at := topology.Place{Device: x.device, Port: cmp.Or(x.port.LAG, x.port.Name)}
		if to, ok := shared[at]; ok {
			return to
		}
		return at
	}
	parts := map[topology.Place][]topology.Place{} // a port, or a LAG and its members, at both ends
	for i := range interfaces {
		x := &interfaces[i]
		x.before = x.crowd.State
		parts[top(x)] = append(parts[top(x)], topology.Place{Device: x.device, Port: x.port.Name})
	}
	// Some switches say it of a LAG, and others of its members.
	blocked, forwards := map[topology.Place]bool{}, map[topology.Place]time.Time{}
	for _, x := range interfaces {
		on := topology.Place{Device: x.device, Port: cmp.Or(x.port.LAG, x.port.Name)}
		blocked[on], forwards[on] = blocked[on] || x.blocked && (x.linkUp || !x.hasLink), latestOf(forwards[on], x.forwards)
	}
	many, err := s.countNow(ctx, interfaces, top, parts)
	if err != nil {
		return err
	}
	var devices, ports, states []string
	var since, sure []*time.Time
	polls := map[string]*switchPolls{} // when the tables of each device were read
	for i := range interfaces {
		x := &interfaces[i]
		at := topology.Place{Device: x.device, Port: x.port.Name}
		// Nobody is seen on a port that spanning tree blocks. That says nothing about who's there. Whether the same are there after a
		// loss of link shows once it lets them through.
		link := x.linkedAt()
		if x.crowd.Unsure(link) {
			link = latestOf(link, forwards[at])
		}
		if !s.forwarded[x.device] || x.port.LAG != "" || knownUplink(x) || blocked[at] || x.crowd.Settled(many[top(x)], x.hasLink, link) {
			continue
		}
		for _, part := range parts[top(x)] {
			if polls[part.Device] == nil {
				if polls[part.Device], err = s.pollsOf(ctx, part.Device); err != nil {
					return err
				}
			}
		}
		readings, err := s.readingsOf(ctx, x, parts[top(x)], polls, link)
		if err != nil {
			return err
		}
		before, later := crowdBefore(x.crowd, readings)
		is, linked := topology.Crowding(before, later, x.hasLink, link)
		if is == x.crowd {
			continue
		}
		if x.crowd.State != topology.NoCrowd && is.State == topology.NoCrowd {
			s.resolved[at] = true                     // whoever got there meanwhile, and is there now, is plugged in there
			if x.crowd.State == topology.MaybeCrowd { // and whoever was, in the one reading that had many
				s.passed[at] = span{x.crowd.Since, x.crowd.Since}
				if n := slices.IndexFunc(readings, func(r topology.Reading) bool { return r.At.Equal(x.crowd.Since) }); n >= 0 {
					s.passed[at] = span{readings[n].At, readings[n].Until}
				}
			} else if !linked.IsZero() { // or since the link came back
				s.passed[at] = span{linked, readings[len(readings)-1].Until}
			}
		}
		if on, ok := shared[at]; ok && is.State == topology.IsCrowd && x.before != topology.IsCrowd {
			began := firstPart(is.Since, parts[on], polls)
			if prev, seen := s.sharedSince[on]; !seen || began.Before(prev) {
				s.sharedSince[on] = began
			}
		}
		x.crowd = is
		devices, ports, states = append(devices, x.device), append(ports, x.port.Name), append(states, string(is.State))
		since, sure = append(since, nilOr(is.Since)), append(sure, nilOr(is.Sure))
	}
	if len(ports) == 0 {
		return nil
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_interfaces i SET crowd = n.crowd, crowd_at = n.at, crowd_sure_at = n.sure
		FROM unnest($2::text[], $3::text[], $4::text[], $5::timestamptz[], $6::timestamptz[]) AS n (device, port, crowd, at, sure)
		WHERE i.org_id = $1 AND i.infrastructure_device_id = n.device AND i.name = n.port`, s.org, devices, ports, states, since, sure); err != nil {
		return fmt.Errorf("ingest: noting where many devices are: %w", err)
	}
	return nil
}

// firstPart is since when a crowd on a shared LAG can have been there, if it was first seen at a time. Either switch can have had a part
// of it in the reading before, which was too few by itself. One reading can have failed in between.
func firstPart(since time.Time, parts []topology.Place, polls map[string]*switchPolls) time.Time {
	began := since
	for _, part := range parts {
		p := polls[part.Device]
		if p == nil {
			continue
		}
		for _, times := range p.times {
			j, _ := slices.BinarySearchFunc(times, since, time.Time.Compare)
			if j == 0 {
				continue
			}
			last, every := times[j-1], 5*time.Minute
			if j > 1 {
				every = min(last.Sub(times[j-2]), topology.Linger/2)
			}
			if since.Sub(last) <= 2*every+time.Minute && last.Before(began) {
				began = last
			}
		}
	}
	return began
}

// knownUplink says that nobody has to count the devices on a port: see lookForCrowds.
func knownUplink(x *interfaceState) bool {
	return x.crowd.State == topology.IsCrowd && x.was.Role == topology.Uplink
}

// countNow counts the devices on each port, or LAG, of the switches whose forwarding tables have just been read, as of
// that reading. A switch that keeps a table for each VLAN sends them one after the other, so what has just come may be a part of
// it. And it can come late, so whoever has left since then counts too. It's only for leaving out the ports about which nothing
// changes.
func (s *switches) countNow(ctx context.Context, interfaces []interfaceState, top func(*interfaceState) topology.Place, parts map[topology.Place][]topology.Place) (map[topology.Place]int, error) {
	since := map[topology.Place]time.Time{}
	for i := range interfaces {
		x := &interfaces[i]
		if at, read := s.forwardedAt[x.device]; read && x.port.LAG == "" && !knownUplink(x) { // that has thousands
			if first, ok := since[top(x)]; !ok || at.Before(first) {
				since[top(x)] = at
			}
		}
	}
	if len(since) == 0 {
		return nil, nil
	}
	var devices, ports []string
	var times []time.Time
	of := map[topology.Place]topology.Place{}
	for on, at := range since {
		for _, p := range parts[on] {
			devices, ports, times, of[p] = append(devices, p.Device), append(ports, p.Port), append(times, at), on
		}
	}
	seen := map[topology.Place]map[identity.MAC]bool{}
	var at topology.Place
	var mac net.HardwareAddr
	rows, _ := s.Query(ctx, `SELECT DISTINCT r.infrastructure_device_id, r.port, r.mac FROM unnest($2::text[], $3::text[], $4::timestamptz[]) AS t (device, port, at)
		JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = t.device AND r.port = t.port AND (r.last_at IS NULL OR r.last_at >= t.at - interval '5 minutes')`, s.org, devices, ports, times) // a round can take that long
	if _, err := pgx.ForEachRow(rows, []any{&at.Device, &at.Port, &mac}, func() error {
		m, on := macOf(mac), of[at]
		if topology.CountsAsOne(m) && s.owners[m] == "" {
			if seen[on] == nil {
				seen[on] = map[identity.MAC]bool{}
			}
			seen[on][m] = true
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: counting who's on each port: %w", err)
	}
	out := map[topology.Place]int{}
	for on, macs := range seen {
		out[on] = len(macs)
	}
	return out, nil
}

// crowdBefore is what a port was before the readings that count, and those: what it became since then comes out of them again.
// Whatever was before it became clear that it's a crowd doesn't matter.
func crowdBefore(is topology.Crowd, readings []topology.Reading) (topology.Crowd, []topology.Reading) {
	switch {
	case is.State != topology.IsCrowd || len(readings) == 0:
	case !is.Sure.IsZero() && !is.Sure.Before(readings[0].At):
		return is, slices.DeleteFunc(slices.Clone(readings), func(r topology.Reading) bool { return !r.At.After(is.Sure) })
	case is.Since.Before(readings[0].At):
		return is, readings
	}
	return topology.Crowd{}, readings
}

type switchPolls struct {
	times  map[string][]time.Time
	rounds map[topology.Poll]time.Time
}

// pollsOf is when each of a device's tables was read, in order.
func (s *switches) pollsOf(ctx context.Context, device string) (*switchPolls, error) {
	polls := &switchPolls{map[string][]time.Time{}, map[topology.Poll]time.Time{}}
	var began *time.Time
	var table string
	var at time.Time
	rows, _ := s.Query(ctx, `SELECT context, polled_at, vlan_round FROM forwarding_polls WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY 1, 2`, s.org, device)
	if _, err := pgx.ForEachRow(rows, []any{&table, &at, &began}, func() error {
		polls.times[table] = append(polls.times[table], at.UTC())
		if began != nil {
			polls.rounds[topology.Poll{Table: table, At: at.UTC()}] = began.UTC()
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: reading when tables were read: %w", err)
	}
	return polls, nil
}

// readingsOf counts the devices on a port, in each reading that's kept. parts are all the ports that are one place with it.
func (s *switches) readingsOf(ctx context.Context, x *interfaceState, parts []topology.Place, polls map[string]*switchPolls, link time.Time) ([]topology.Reading, error) {
	var runs, beside []topology.TableRun
	var device string
	var mac net.HardwareAddr
	var r topology.TableRun
	var last *time.Time
	var devices, ports []string
	for _, p := range parts {
		devices, ports = append(devices, p.Device), append(ports, p.Port)
	}
	rows, _ := s.Query(ctx, `SELECT r.infrastructure_device_id, r.context, r.mac, r.first_at, r.last_at FROM unnest($2::text[], $3::text[]) AS p (device, port)
		JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = p.device AND r.port = p.port`, s.org, devices, ports)
	if _, err := pgx.ForEachRow(rows, []any{&device, &r.Table, &mac, &r.First, &last}, func() error {
		r.MAC, r.First, r.Last, r.Open = macOf(mac), r.First.UTC(), zeroOr(last), last == nil
		times := polls[device].times[r.Table]
		if !topology.CountsAsOne(r.MAC) || s.owners[r.MAC] != "" || len(times) == 0 {
			return nil
		}
		if r.Open {
			r.Last = times[len(times)-1]
		}
		if device != x.device {
			beside = append(beside, r)
		} else {
			runs = append(runs, r)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: reading who was on a port: %w", err)
	}
	read := s.read[x.device]
	return topology.Counts(runs, beside, polls[x.device].times, polls[x.device].rounds, link, func(at time.Time) bool { return !x.looked || read.baseline(at) }), nil
}

// portNews is a port that begins to lead on to something.
type portNews struct {
	place   topology.Place
	at      time.Time
	byCrowd bool
	// polled says that a polled device seems to be at the other end, to is its inventory ID, and unasked says that it couldn't
	// be read since.
	polled  bool
	to      string
	unasked bool
}

// leads says what people know of a port from now on, and what they're to be told, if anything. Whoever is behind something isn't
// told of by themselves any more, so nobody can make a port lead on without that. before is what they knew, open whether there's
// anything to tell at all, crowd since when it has many devices, and linkSince since when it has its link, or none.
//
// They're told once each time that it begins. A switch that nobody reads is news as well where only one that's read was, in its
// place or in between. What they've been told of has to be gone for an hour (Linger), or the port has to lose its link, before the
// same thing is news again: announcing something else for a moment is neither a way around that, nor one to have them told all
// the time.
func (s *switches) leads(ctx context.Context, on topology.Place, is topology.Assignment, toDevice string, elsewhere bool, before lead, open bool, crowd topology.Crowd, linkUp bool, linkSince time.Time) (lead, *portNews, error) {
	read := s.readOf(on)
	// By the readings of the port's own switch, and not by the clock: they can come long after they were made.
	now := latestOf(read.neighbors, read.forwarding)
	if now.IsZero() {
		now = s.evidence.batch.Now
	}
	gone := func() bool {
		if before.quietAt.IsZero() {
			before.quietAt = now
		}
		return now.Sub(before.quietAt) >= topology.Linger
	}
	// A switch that stops being read can still be in the forwarding table. Remember that it's the same
	// neighbor even while the port's role is unknown, until the table has been read again.
	if before.told && s.lapsed[on] && is.Unread {
		before.unread = true
	}
	switch {
	case is.Role == topology.Unknown: // that's decided once the device at the other end has been read
		return before, nil, nil
	case is.Role == topology.Edge && !is.LeadsOn:
		if !before.told && before.since.IsZero() || !before.seenAt.IsZero() && linkSince.After(before.seenAt) || gone() {
			return lead{}, nil, nil
		}
		return before, nil, nil
	}
	// A silent replacement has no announcement of its own. The port has got a new link since, and many devices are there again.
	// If the old switch is only off, nobody is, and its crowd is from before. seenAt can have moved up to the link by now.
	replaced := before.told && !before.unread && is.Role == topology.Edge && is.ByCrowd &&
		linkUp && crowd.Sure.After(linkSince) && !linkSince.Before(before.seenAt)
	if before.told && (before.unread || !is.Unread && !replaced) {
		if !before.unread || is.Role == topology.Edge || is.Unread {
			before.quietAt = time.Time{}
		} else if gone() {
			before.unread, before.quietAt = false, time.Time{}
		}
		// The neighbors can arrive before the forwarding table that ends a crowd, or the other way round.
		// Wait for both tables that the switch supplies before treating the old switch as still there.
		fresh := func(at time.Time) bool { return cmp.Or(at, now).Sub(linkSince) > topology.Linger }
		if linkSince.After(before.seenAt) && fresh(read.neighbors) && fresh(read.forwarding) {
			before.seenAt = linkSince
		}
		return before, nil, nil
	}
	n := &portNews{place: on, at: read.neighbors, byCrowd: is.ByCrowd && is.Role == topology.Edge}
	if n.byCrowd {
		n.at = crowd.Since
		if replaced {
			n.at = latestOf(crowd.Since, linkSince)
		}
	} else if is.Reason == topology.ByAddress && !is.Unread {
		n.at = read.forwarding
	} else if is.Said {
		n.at = s.read[is.Device].neighbors
	}
	if n.at.IsZero() {
		n.at = s.evidence.batch.Now
	}
	unread := is.Role == topology.Edge || is.Unread
	known := lead{told: true, unread: unread, seenAt: cmp.Or(before.seenAt, latestOf(n.at, linkSince))}
	if !open || before.since.IsZero() && (read.baseline(n.at) || !unread && s.onlyRecognized(on)) {
		return known, nil, nil
	}
	if unread {
		return known, n, nil
	}
	if !before.since.IsZero() {
		n.at = before.since
	}
	n.polled, n.to = true, toDevice
	confirmed, asked, err := s.confirms(ctx, on, is, elsewhere, n.at)
	if err != nil || confirmed {
		return known, nil, err
	}
	late := now.Sub(n.at) > topology.Linger
	switch {
	case asked.IsZero():
		n.unasked = true
	case before.checked.IsZero(): // its neighbors may only have been on their way
		before.checked = asked
	case asked.Sub(before.checked) >= 4*time.Minute:
		late = true
	}
	if late {
		return known, n, nil
	}
	return lead{since: n.at, checked: before.checked, seenAt: known.seenAt}, nil, nil
}

// onlyRecognized says that nothing has happened on a port, except that it's known now who has been there all along.
func (s *switches) onlyRecognized(on topology.Place) bool {
	return slices.ContainsFunc(s.wiring.Parts(on), func(p topology.Place) bool { return s.recognized[p] })
}

// readOf is when a place was last read: by the switch that it's on, or by both, if two share a LAG. Their first cycle is over once
// both have had one.
func (s *switches) readOf(on topology.Place) tablesRead {
	read := s.read[on.Device]
	for _, p := range s.wiring.Parts(on) {
		if other := s.read[p.Device]; p.Device != on.Device {
			read.interfaces, read.neighbors, read.forwarding = latestOf(read.interfaces, other.interfaces), latestOf(read.neighbors, other.neighbors), latestOf(read.forwarding, other.forwarding)
			if !read.baselineUntil.IsZero() {
				read.baselineUntil = other.baselineUntil
				if first := s.read[on.Device].baselineUntil; !other.baselineUntil.IsZero() {
					read.baselineUntil = latestOf(first, other.baselineUntil)
				}
			}
		}
	}
	return read
}

// confirms says whether a switch that's read confirms that it's on a port, as somebody says there, or as its address on the port
// does. Anybody can say that, and send with its address, but only that switch can say who its neighbors are. It has to name this
// very port: it may well be on another one of the same switch. If nobody can tell for certain which port it means, that's no
// confirmation. asked is when it was last read after a time, or zero.
//
// If it has no neighbors to show, or if nobody announces it on the port, neither may hear the other: something in between doesn't
// pass that on, or they speak different protocols. Then the forwarding tables have to do. See nextTo.
func (s *switches) confirms(ctx context.Context, on topology.Place, is topology.Assignment, elsewhere bool, since time.Time) (confirmed bool, asked time.Time, err error) {
	read := s.read[is.Device]
	theirs := s.neighborLinks[is.Device]
	named := slices.ContainsFunc(theirs, func(to topology.Place) bool {
		return to.Device != "" && to.Port != "" && s.wiring.Place(to.Device, to.Port) == on
	})
	if len(theirs) > 0 && (named || is.Reason == topology.ByNeighbor) {
		if read.neighbors.After(since) {
			asked = read.neighbors
		}
		return named && !asked.IsZero(), asked, nil
	}
	if !read.forwarding.After(since) {
		return false, time.Time{}, nil
	}
	if !elsewhere {
		confirmed, err = s.nextTo(ctx, on, is.Device)
	}
	return confirmed, read.forwarding, err
}

// nextTo says whether another switch is at the other end of a port, by who has had whose address where. Each of the two has the
// other's, and nobody has seen that switch anywhere but in the direction of this one: neither has this one on another port, nor
// a third switch. If two switches share the LAG, either will do for this one. If a third one has the two on different ports, it's in between. It counts for as long as the runs are kept, since whoever
// sends with somebody else's address can win over them for a while.
func (s *switches) nextTo(ctx context.Context, on topology.Place, other string) (bool, error) {
	if s.deviceMACs == nil {
		s.deviceMACs = map[string][]string{}
		for m, device := range s.owners {
			if device != "several" {
				s.deviceMACs[device] = append(s.deviceMACs[device], m.String())
			}
		}
	}
	ours, theirs, we := []string{}, append([]string{}, s.deviceMACs[other]...), map[string]bool{}
	for _, p := range s.wiring.Parts(on) {
		if !we[p.Device] {
			we[p.Device], ours = true, append(ours, s.deviceMACs[p.Device]...)
		}
	}
	toUs, toThem := map[string]map[topology.Place]bool{}, map[string]map[topology.Place]bool{} // where each switch has had them
	var at topology.Place
	var them, now, hasUs bool
	rows, _ := s.Query(ctx, `SELECT r.infrastructure_device_id, r.port, r.mac = ANY ($3::macaddr[]), bool_or(r.last_at IS NULL) FROM forwarding_runs r
		WHERE r.org_id = $1 AND r.mac = ANY ($2::macaddr[] || $3::macaddr[]) AND `+inService("r")+` GROUP BY 1, 2, 3`, s.org, ours, theirs)
	if _, err := pgx.ForEachRow(rows, []any{&at.Device, &at.Port, &them, &now}, func() error {
		p, list := s.wiring.Place(at.Device, at.Port), toUs
		if them {
			list = toThem
		} else if to := s.wiring.Assigned(at.Device, at.Port); at.Device == other && now && (to.Reason != topology.ByNeighbor || we[to.Device]) {
			hasUs = true // and no third one is at the other end there
		}
		if list[at.Device] == nil {
			list[at.Device] = map[topology.Place]bool{}
		}
		list[at.Device][p] = true
		return nil
	}); err != nil {
		return false, fmt.Errorf("ingest: finding out where two switches are: %w", err)
	}
	seen := false
	for device := range we {
		seen = seen || toThem[device][on]
		if len(toThem[device]) > 1 || len(toThem[device]) == 1 && !toThem[device][on] {
			return false, nil
		}
	}
	if !hasUs || !seen {
		return false, nil
	}
	for device, places := range toThem {
		if we[device] || device == other || len(toUs[device]) == 0 {
			continue
		}
		for p := range places {
			if !toUs[device][p] {
				return false, nil
			}
		}
	}
	return true, nil
}

// announcePorts tells of the ports where there's a switch now, or something else with many devices. That's news of its own:
// whoever is behind it is plugged into something that nobody reads, and may be somebody who shouldn't be there.
func (s *switches) announcePorts(ctx context.Context, news []portNews) error {
	told := map[topology.Place]bool{}
	for _, n := range news {
		on := s.wiring.Place(n.place.Device, n.place.Port)
		at := s.place(topology.Location{Place: on})
		if told[on] || at.GetSwitchDeviceId() == "" {
			continue
		}
		told[on] = true
		themselves, err := s.announcers(ctx, on)
		if err != nil {
			return err
		}
		macs := []string{}
		for m := range themselves {
			macs = append(macs, m.String())
		}
		// Who was there before, if that was one device. Some of the others can have been seen a little earlier than the switch.
		// A computer can forward too, for the machines on it, and says so. It's told all the same: anybody can say that they're
		// somebody's computer.
		devices, ports := s.partsOf(on)
		var was string
		var computer bool
		if err := s.QueryRow(ctx, `SELECT coalesce((SELECT CASE WHEN count(DISTINCT m.device_id) = 1 THEN max(t.type) END FROM locations l JOIN device_macs m ON m.org_id = l.org_id AND m.mac = l.mac
				LEFT JOIN device_types_now t ON t.org_id = m.org_id AND t.device_id = m.device_id
				WHERE l.org_id = $1 AND l.infrastructure_device_id = $2 AND l.port = $3 AND l.exact IS DISTINCT FROM false AND NOT l.mac = ANY ($4::macaddr[])
					AND l.since < $5::timestamptz - interval '1 hour' AND (l.current OR l.last_seen > $5::timestamptz - interval '7 days')), ''),
			coalesce((SELECT bool_and(EXISTS (SELECT 1 FROM device_macs m JOIN device_types_now t ON t.org_id = m.org_id AND t.device_id = m.device_id
					WHERE m.org_id = n.org_id AND m.mac = n.mac AND t.type IN ('general purpose', 'storage-misc', 'media device', 'printer', 'webcam', 'remote management')
					AND m.mac = ANY ($4::macaddr[])))
				FROM unnest($6::text[], $7::text[]) AS p (device, port) JOIN infrastructure_neighbors n ON n.org_id = $1 AND n.infrastructure_device_id = p.device AND n.port = p.port
				WHERE n.current AND n.remote_device_id IS NULL AND 'bridge' = ANY (n.capabilities)), false)`,
			s.org, on.Device, on.Port, macs, n.at, devices, ports).Scan(&was, &computer); err != nil {
			return fmt.Errorf("ingest: finding out what's on a port: %w", err)
		}
		said := &eventsv1.SwitchOnPort{Location: at, ByCrowd: n.byCrowd, WasType: was, Computer: computer && !n.byCrowd && !n.polled}
		if n.polled {
			said.LeadsToDeviceId, said.Unasked = n.to, n.unasked
		}
		id := at.GetSwitchDeviceId()
		s.Event(&eventsv1.Event{OccurredAt: timestamppb.New(n.at), DeviceId: &id, Detail: &eventsv1.Event_SwitchOnPort{SwitchOnPort: said}})
	}
	return nil
}

// announcers are the addresses of whoever announces itself on a port as something that forwards. They're at the port themselves,
// whoever is behind them. Anybody can announce anything, so it only counts now, and if the switch has the address on the port.
func (s *switches) announcers(ctx context.Context, p topology.Place) (map[identity.MAC]bool, error) {
	if m, ok := s.announces[p]; ok {
		return m, nil
	}
	devices, ports := s.partsOf(p)
	rows, _ := s.Query(ctx, `WITH ports AS (SELECT * FROM unnest($2::text[], $3::text[]) AS p (device, port)),
		n AS (SELECT n.mac, CASE WHEN n.remote_device_id IS NULL THEN n.port_mac END AS port_mac, n.addresses, d.address_space_id AS space FROM infrastructure_neighbors n JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
			WHERE n.org_id = $1 AND (n.infrastructure_device_id, n.port) IN (SELECT device, port FROM ports) AND n.current AND 'bridge' = ANY (n.capabilities)),
		them AS (SELECT m.device_id FROM n JOIN device_macs m ON m.org_id = $1 AND m.mac IN (n.mac, n.port_mac) AND m.address_space_id IN ('', n.space)
			UNION SELECT b.device_id FROM n JOIN bindings b ON b.org_id = $1 AND b.address_space_id = n.space AND b.ip = ANY (n.addresses) AND b.closed_at IS NULL AND NOT b.contested),
		macs AS (SELECT mac FROM n WHERE mac IS NOT NULL UNION SELECT port_mac FROM n WHERE port_mac IS NOT NULL UNION SELECT m.mac FROM them JOIN device_macs m ON m.org_id = $1 AND m.device_id = them.device_id)
		SELECT mac FROM macs WHERE EXISTS (SELECT 1 FROM forwarding_runs r WHERE r.org_id = $1 AND r.mac = macs.mac AND (r.infrastructure_device_id, r.port) IN (SELECT device, port FROM ports) AND r.last_at IS NULL)`,
		s.org, devices, ports)
	out := map[identity.MAC]bool{}
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&mac}, func() error { out[macOf(mac)] = true; return nil }); err != nil {
		return nil, fmt.Errorf("ingest: finding out who announces itself on a port: %w", err)
	}
	s.announces[p] = out
	return out, nil
}

// partsOf are all the ports that are one place, for a query.
func (s *switches) partsOf(p topology.Place) (devices, ports []string) {
	for _, part := range s.wiring.Parts(p) {
		devices, ports = append(devices, part.Device), append(ports, part.Port)
	}
	return devices, ports
}

// loadStates reads what's stored of each device as a whole.
func (s *switches) loadStates(ctx context.Context, index map[string]int, switches []topology.Switch, identities []topology.Identity) error {
	type peer struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
	}
	peers := map[string][]peer{}
	var id, name string
	var interfacesAt, neighborsAt, neighborsBefore, forwardingAt, baselineUntil, interfacesBefore *time.Time
	var list []peer
	rows, _ := s.Query(ctx, `SELECT infrastructure_device_id, system_name, interfaces_at, neighbors_at, neighbors_before, forwarding_at, baseline_until, interfaces_before, mlag_peers FROM infrastructure_state t WHERE org_id = $1 AND `+inService("t"), s.org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &interfacesAt, &neighborsAt, &neighborsBefore, &forwardingAt, &baselineUntil, &interfacesBefore, &list}, func() error {
		i, ok := index[id]
		if !ok {
			list = nil
			return nil // see rewire
		}
		if name != "" { // until it has said its name, what the administrator calls it has to do
			identities[i].Name = name
		}
		at := tablesRead{zeroOr(interfacesAt), zeroOr(neighborsAt), zeroOr(forwardingAt), zeroOr(baselineUntil), zeroOr(interfacesBefore)}
		switches[i].LinksRead, switches[i].LinksBefore = at.neighbors, zeroOr(neighborsBefore)
		s.read[id] = at
		peers[id], list = list, nil
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: loading the state of the switches: %w", err)
	}

	has := map[identity.AddrKey]string{}
	for i, d := range s.net.devices {
		has[identity.AddrKey{Space: identity.SpaceID(d.Space), IP: d.Address}] = d.ID
		// Until it has been read, a new device could turn out to be a switch. If it never answers,
		// it's like one that nobody polls.
		if d.Eye == "" || s.evidence.batch.Now.Sub(d.Added) > topology.Linger {
			switches[i].Forwards = topology.ForwardsNothing
		}
	}
	var space string
	var ip netip.Addr
	rows, _ = s.Query(ctx, `SELECT a.infrastructure_device_id, a.address_space_id, a.ip FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE a.org_id = $1 AND `+inventory.InService("d")+` AND `+itsOwnAddress+` ORDER BY 2, 3, 1`, s.org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &space, &ip}, func() error {
		if _, ok := index[id]; !ok {
			return nil // see rewire
		}
		k := identity.AddrKey{Space: identity.SpaceID(space), IP: ip}
		identities[index[id]].Addresses = append(identities[index[id]].Addresses, k)
		if _, taken := has[k]; !taken {
			has[k] = id
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: loading the switches' addresses: %w", err)
	}
	for i, d := range s.net.devices {
		for _, p := range peers[d.ID] {
			if a, err := netip.ParseAddr(p.IP); err == nil {
				if other := has[identity.AddrKey{Space: identity.SpaceID(d.Space), IP: a}]; other != "" {
					switches[i].Peers = append(switches[i].Peers, other)
				}
			}
		}
	}

	var forwards bool
	rows, _ = s.Query(ctx, `SELECT d.infrastructure_device_id,
			(SELECT true FROM forwarding_runs r WHERE r.org_id = d.org_id AND r.infrastructure_device_id = d.infrastructure_device_id LIMIT 1) IS NOT NULL
		FROM infrastructure_devices d WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL
			AND (SELECT true FROM forwarding_polls p WHERE p.org_id = d.org_id AND p.infrastructure_device_id = d.infrastructure_device_id LIMIT 1)`, s.org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &forwards}, func() error {
		if i, ok := index[id]; ok {
			switches[i].Forwards = topology.ForwardsNothing
			if forwards {
				switches[i].Forwards = topology.ForwardsHosts
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: finding out which devices are switches: %w", err)
	}

	var port, treatAs string
	rows, _ = s.Query(ctx, `SELECT infrastructure_device_id, port, treat_as FROM port_overrides WHERE org_id = $1`, s.org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &port, &treatAs}, func() error {
		if i, ok := index[id]; ok {
			switches[i].Overrides[port] = topology.Role(treatAs)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: loading what administrators say about ports: %w", err)
	}
	return nil
}

// saidThere is a device that says that it's at the other end of a port.
type saidThere struct {
	topology.Place
	by string
}

// leaveOutdated forgets which port at the other end devices have named that aren't read any more, once that can't be told from it. Nobody would
// ever hear that they're somewhere else, or off. The port has got another link since, or none, and they've had an hour to be read again. If
// nobody knows about its link, it counts for a day.
//
// Nor does it count for a switch that's only just being read for the first time: what it hears itself is still to come. Its neighbors are
// read before its forwarding table, if they're read at all.
func (s *switches) leaveOutdated(switches []topology.Switch, interfaces []interfaceState) {
	at := map[topology.Place]*interfaceState{}
	for i := range interfaces {
		x := &interfaces[i]
		at[topology.Place{Device: x.device, Port: x.port.Name}] = x
	}
	for i := range switches {
		by := &switches[i]
		for n := range by.Links {
			l := &by.Links[n]
			x := at[topology.Place{Device: l.Device, Port: l.At}]
			if l.At == "" || x == nil {
				continue
			}
			read := s.read[l.Device]
			now := latestOf(read.interfaces, latestOf(read.neighbors, read.forwarding))
			if read.neighbors.IsZero() && read.forwarding.IsZero() || now.Sub(by.LinksRead) > linksKept || x.hasLink && x.linkSince.After(by.LinksRead) && now.Sub(x.linkSince) > topology.Linger {
				l.At = ""
			}
		}
	}
}

// loadLinks finds out who the neighbors are, and writes that down if it's news.
func (s *switches) loadLinks(ctx context.Context, index map[string]int, switches []topology.Switch, resolver *topology.Resolver) error {
	// Many neighbors are the same few switches, so each of those is only looked at once.
	rows, _ := s.Query(ctx, `WITH access_points AS MATERIALIZED (SELECT x.id FROM (SELECT DISTINCT remote_device_id AS id FROM infrastructure_neighbors
			WHERE org_id = $1 AND remote_device_id IS NOT NULL) x WHERE is_access_point($1, x.id))
		SELECT n.infrastructure_device_id, n.port, n.protocol, n.neighbor, n.remote_port, n.remote_port_description, n.mac, n.port_mac, n.system_name, n.capabilities, n.addresses,
			coalesce(n.announced_since, n.first_seen), n.last_seen, n.current, coalesce(n.remote_device_id, ''), n.remote_interface,
			'bridge' = ANY (n.capabilities), n.capabilities && '{telephone,wlan_access_point}'
				-- Desk phones that only announce bridge still give themselves away by LLDP-MED class III.
				OR coalesce((n.med ->> 'class')::int = 3, false)
				-- Some access points and desk phones only say that they're a bridge. They're known by the MAC that they announce, or by
				-- the address where they're managed. Anybody can announce either, so it has to be on the port too, once it has had an hour.
				OR EXISTS (SELECT 1 FROM device_macs m JOIN device_types_now t ON t.org_id = m.org_id AND t.device_id = m.device_id AND t.type IN ('WAP', 'VoIP phone')
					WHERE m.org_id = n.org_id AND m.address_space_id IN ('', d.address_space_id) AND n.remote_device_id IS NULL
						AND m.mac = ANY (ARRAY(SELECT n.mac UNION SELECT n.port_mac UNION SELECT b.mac FROM bindings b
							WHERE b.org_id = n.org_id AND b.address_space_id = d.address_space_id AND b.ip = ANY (n.addresses) AND b.closed_at IS NULL AND NOT b.contested))
						AND (greatest(coalesce(n.announced_since, n.first_seen), CASE WHEN ps.link = 'up' THEN ps.link_by END)
							> greatest(st.forwarding_at, n.last_seen) - interval '1 hour' OR EXISTS (SELECT 1 FROM forwarding_runs f
							WHERE f.org_id = n.org_id AND f.infrastructure_device_id = n.infrastructure_device_id AND f.mac = m.mac AND f.port IN (n.port, i.lag))))
				OR coalesce(n.remote_device_id IN (SELECT id FROM access_points), false)
		FROM infrastructure_neighbors n JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		LEFT JOIN infrastructure_state st USING (org_id, infrastructure_device_id)
		LEFT JOIN infrastructure_interfaces i ON i.org_id = n.org_id AND i.infrastructure_device_id = n.infrastructure_device_id AND i.name = n.port
		LEFT JOIN port_states ps ON ps.org_id = n.org_id AND ps.infrastructure_device_id = n.infrastructure_device_id AND ps.port = n.port
		WHERE n.org_id = $1 AND `+inService("n"), s.org)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n neighborState, err error) {
		var mac, portMAC net.HardwareAddr
		err = row.Scan(&n.device, &n.Port, (*string)(&n.Protocol), &n.ID, &n.RemotePort, &n.RemotePortDescription, &mac, &portMAC, &n.Name, &n.Capabilities, &n.Addresses,
			&n.first, &n.last, &n.current, &n.remote, &n.remotePort, &n.forwards, &n.access)
		n.MAC, n.portMAC, n.last = macOf(mac), macOf(portMAC), n.last.UTC()
		return n, err
	})
	if err != nil {
		return fmt.Errorf("ingest: loading the neighbors: %w", err)
	}
	// The newest look at each protocol, so that one that's behind the other isn't taken for
	// silence.
	type table struct {
		device   string
		protocol topology.Protocol
	}
	read := map[table]time.Time{}
	for _, n := range list {
		if k := (table{n.device, n.Protocol}); n.current && n.last.After(read[k]) {
			read[k] = n.last
		}
	}
	resolved := make([]string, len(list))
	remotePorts := make([]string, len(list))
	for idx, n := range list {
		if _, ok := index[n.device]; !ok {
			continue
		}
		resolved[idx] = resolver.Resolve(n.device, n.Neighbor)
		if resolved[idx] != "" {
			remotePorts[idx] = resolver.RemotePort(resolved[idx], n.Neighbor)
		}
	}
	who := oneMachine(list, resolved)
	says := maps.Clone(s.relabeled) // where somebody announces something else than the last time
	var changed [6][]string
	var remotes []*string
	var lapsed []topology.Place
	for idx, n := range list {
		i, ok := index[n.device]
		if !ok {
			continue // see rewire
		}
		remote, port := resolved[idx], remotePorts[idx]
		link := topology.Link{Port: n.Port, Device: remote, At: port, Who: who[idx], Last: n.last, Switch: n.forwards && !n.access, Access: n.access}
		if at := read[table{n.device, n.Protocol}]; n.current {
			link.Last = switches[i].LinksRead
		} else if !at.IsZero() {
			link.Last = switches[i].LinksRead.Add(n.last.Sub(at)) // as long ago as by its own table
		}
		switches[i].Links = append(switches[i].Links, link)
		if n.current {
			s.neighborLinks[n.device] = append(s.neighborLinks[n.device], topology.Place{Device: remote, Port: port})
			if port != "" && n.first.Before(switches[i].LinksRead) && !says[topology.Place{Device: n.device, Port: n.Port}] {
				if s.longSaid == nil {
					s.longSaid = map[saidThere]bool{}
				}
				s.longSaid[saidThere{topology.Place{Device: remote, Port: port}, n.device}] = true
			}
			if n.access {
				s.accessible[n.device] = append(s.accessible[n.device], accessPoint{n.Port, n.first.UTC()})
			}
		}
		if remote == n.remote && port == n.remotePort {
			continue
		}
		if n.current && n.remote != "" && remote == "" {
			lapsed = append(lapsed, topology.Place{Device: n.device, Port: n.Port})
		}
		if at := (topology.Place{Device: n.device, Port: n.Port}); n.current && remote != n.remote {
			s.relabeled[at] = true // the index has what it's called
			if n.remote == "" && n.first.Before(switches[i].LinksRead) && !says[at] {
				s.recognized[at] = true
			}
		}
		for c, v := range []string{n.device, n.Port, string(n.Protocol), n.ID, n.RemotePort, port} {
			changed[c] = append(changed[c], v)
		}
		var to *string
		if remote != "" {
			to = &remote
		}
		remotes = append(remotes, to)
	}
	for _, p := range lapsed {
		i := index[p.Device]
		if n := slices.IndexFunc(switches[i].Ports, func(x topology.Port) bool { return x.Name == p.Port }); n >= 0 {
			s.lapsed[topology.Place{Device: p.Device, Port: cmp.Or(switches[i].Ports[n].LAG, p.Port)}] = true
		}
	}
	if len(remotes) == 0 {
		return nil
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_neighbors o SET remote_device_id = n.remote, remote_interface = n.interface
		FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[]) AS n (device, port, protocol, neighbor, remote_port, interface, remote)
		WHERE o.org_id = $1 AND (o.infrastructure_device_id, o.port, o.protocol, o.neighbor, o.remote_port) = (n.device, n.port, n.protocol, n.neighbor, n.remote_port)`,
		s.org, changed[0], changed[1], changed[2], changed[3], changed[4], changed[5], remotes); err != nil {
		return fmt.Errorf("ingest: storing who the neighbors are: %w", err)
	}
	return nil
}

// oneMachine gives the neighbors that are one machine the same name, and all others one of their own: a phone can speak both LLDP and
// CDP, and an access point announces itself on each port of a LAG. It's the same one if it's read, or by its MAC. An address, or
// what it calls itself, only counts for two protocols on one port: phones of a kind can all have the same name.
func oneMachine(list []neighborState, resolved []string) []string {
	first := make([]int, len(list)) // one that each belongs to, which is the first of them in the end
	speaks := make([]map[topology.Protocol]bool, len(list))
	for i, n := range list {
		first[i], speaks[i] = i, map[topology.Protocol]bool{n.Protocol: true}
	}
	find := func(i int) int {
		for first[i] != i {
			i = first[i]
		}
		return i
	}
	type sign struct{ device, port, what string }
	seen := map[sign][]int{}
	same := func(i int, by sign) {
		for _, j := range seen[by] {
			a, b := find(j), find(i)
			if a == b || by.port != "" && slices.ContainsFunc(slices.Collect(maps.Keys(speaks[b])), func(p topology.Protocol) bool { return speaks[a][p] }) {
				continue
			}
			a, b = min(a, b), max(a, b)
			first[b] = a
			maps.Copy(speaks[a], speaks[b])
		}
		seen[by] = append(seen[by], i)
	}
	for i, n := range list {
		if resolved[i] != "" {
			same(i, sign{n.device, "", resolved[i]})
		}
		for _, m := range []identity.MAC{n.MAC, n.portMAC} {
			if !m.IsZero() {
				same(i, sign{n.device, "", m.String()})
			}
		}
	}
	for i, n := range list {
		for _, ip := range n.Addresses {
			if ip.IsGlobalUnicast() {
				same(i, sign{n.device, n.Port, ip.Unmap().String()})
			}
		}
	}
	for i, n := range list {
		if name := strings.ToLower(n.Name); name != "" {
			same(i, sign{n.device, n.Port, "called " + name})
		}
	}
	out := make([]string, len(list))
	for i := range list {
		out[i] = fmt.Sprint("machine ", find(i))
	}
	return out
}

// loadAccessPoints finds out which of the devices that a crowded port may lead to are access points.
func (s *switches) loadAccessPoints(ctx context.Context, index map[string]int, switches []topology.Switch) error {
	ids := []string{}
	for _, x := range switches {
		for id, ports := range x.Carries {
			if i, ok := index[id]; ok && switches[i].Forwards == topology.ForwardsNothing && slices.ContainsFunc(ports, func(p string) bool { return x.Crowded[p] }) {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, _ := s.Query(ctx, `SELECT DISTINCT id FROM unnest($2::text[]) AS x (id) WHERE is_access_point($1, id)`, s.org, ids)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: finding out which devices are access points: %w", err)
	}
	for _, id := range list {
		switches[index[id]].AccessPoint = true
	}
	return nil
}

// loadCarried finds the devices' own addresses in each other's forwarding tables. That's known
// from the last time, unless a table has been read since, or an address is another device's.
func (s *switches) loadCarried(ctx context.Context, index map[string]int, switches []topology.Switch) error {
	var id string
	var carries map[string][]string
	known := map[string]map[string][]string{}
	rows, _ := s.Query(ctx, `SELECT infrastructure_device_id, carries FROM infrastructure_state t WHERE org_id = $1 AND `+inService("t"), s.org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &carries}, func() error { known[id], carries = carries, nil; return nil }); err != nil {
		return fmt.Errorf("ingest: loading what the switches carry: %w", err)
	}
	read := []string{}
	for device := range known {
		if s.renamed || s.forwarded[device] {
			read = append(read, device)
		}
	}
	runs, err := s.carriedRuns(ctx, read)
	if err != nil {
		return err
	}
	byDevice := map[string][]topology.Run{}
	for _, r := range runs {
		byDevice[r.Device] = append(byDevice[r.Device], r)
	}
	for _, device := range read {
		is := topology.Carried(byDevice[device], s.owner)
		delete(is, "several")
		if maps.EqualFunc(is, known[device], slices.Equal) {
			continue
		}
		// An access point that doesn't announce itself is on the ports where its address is.
		for _, ports := range []map[string][]string{known[device], is} {
			for other, list := range ports {
				for _, port := range list {
					if !slices.Contains(known[device][other], port) || !slices.Contains(is[other], port) {
						s.relabeled[topology.Place{Device: device, Port: port}] = true
					}
				}
			}
		}
		known[device] = is
		doc, err := json.Marshal(is)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		if _, err := s.Exec(ctx, `UPDATE infrastructure_state SET carries = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, device, doc); err != nil {
			return fmt.Errorf("ingest: storing what a switch carries: %w", err)
		}
	}
	for device, is := range known {
		switches[index[device]].Carries = is
	}
	return nil
}

// Keep the interface MACs out of the join between runs and devices. With
// a large batch Postgres can otherwise pair every MAC with every device,
// reading the same MAC's entire history once per device.
func (s *switches) carriedRuns(ctx context.Context, read []string) ([]topology.Run, error) {
	if len(read) == 0 {
		return nil, nil
	}
	return s.loadRuns(ctx, `r.infrastructure_device_id = ANY($2) AND r.mac = ANY(ARRAY(
		SELECT DISTINCT mac FROM infrastructure_interfaces i WHERE org_id = $1 AND mac IS NOT NULL AND NOT `+notItsOwn+`))`, read)
}

// loadRuns returns the forwarding runs that a condition selects. $1 is the organization.
func (s *switches) loadRuns(ctx context.Context, condition string, args ...any) ([]topology.Run, error) {
	rows, _ := s.Query(ctx, `
		WITH runs AS MATERIALIZED (SELECT * FROM forwarding_runs r WHERE r.org_id = $1 AND `+inService("r")+` AND `+condition+`),
			polls AS MATERIALIZED (SELECT t.*, (SELECT max(p.polled_at) FROM forwarding_polls p WHERE p.org_id = $1
				AND p.infrastructure_device_id = t.infrastructure_device_id AND p.context = t.context) AS newest
				FROM (SELECT DISTINCT infrastructure_device_id, context FROM runs) t)
		SELECT r.infrastructure_device_id, r.mac, r.vlan, r.port, r.first_at, coalesce(r.last_at, p.newest), r.last_at IS NULL, p.newest
		FROM runs r JOIN polls p USING (infrastructure_device_id, context) WHERE p.newest IS NOT NULL`, append([]any{s.org}, args...)...)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r topology.Run, err error) {
		var mac net.HardwareAddr
		err = row.Scan(&r.Device, &mac, &r.VLAN, &r.Port, &r.First, &r.Last, &r.Current, &r.Polled)
		r.MAC, r.First, r.Last, r.Polled = macOf(mac), r.First.UTC(), r.Last.UTC(), r.Polled.UTC()
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: loading forwarding entries: %w", err)
	}
	return list, nil
}
