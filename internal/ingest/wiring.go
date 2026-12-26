package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// inService is true for a row of the table x that's about a polled device in service. What's kept of the others is
// history, and says nothing about how things are wired now. Those in service are network.devices.
func inService(x string) string {
	return `EXISTS (SELECT 1 FROM infrastructure_devices sd WHERE sd.org_id = ` + x + `.org_id AND sd.infrastructure_device_id = ` + x + `.infrastructure_device_id AND ` + inventory.InService("sd") + `)`
}

// interfaceState is what's stored of a port that has to do with how things are wired.
type interfaceState struct {
	device string
	port   topology.Port
	was    topology.Assignment
	// foreign says that its MAC address is some other device's.
	foreign bool
}

// neighborState is what's stored of a neighbor.
type neighborState struct {
	device string
	topology.Neighbor
	last       time.Time
	current    bool
	remote     string
	remotePort string
}

// rewire works out how the polled devices are connected, from all that's stored of them, and
// what each of their ports is by that. It notes the ports that are something else than before.
func (s *switches) rewire(ctx context.Context) error {
	switches, index := make([]topology.Switch, len(s.net.devices)), map[string]int{}
	identities := make([]topology.Identity, len(s.net.devices))
	for i, d := range s.net.devices {
		index[d.ID] = i
		switches[i] = topology.Switch{Device: d.ID, Overrides: map[string]topology.Role{}, Carries: map[string][]string{}}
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
		if x.port.MAC.IsZero() || x.foreign {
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
	for i := range identities {
		identities[i].Ports = switches[i].Ports
	}
	if err := s.loadStates(ctx, index, switches, identities); err != nil {
		return err
	}
	if err := s.loadLinks(ctx, index, switches, topology.NewResolver(identities)); err != nil {
		return err
	}
	if err := s.loadCarried(ctx, index, switches); err != nil {
		return err
	}

	s.wiring = topology.Wire(switches)
	// Which switch another one shares a LAG with isn't stored, so those are always looked at.
	paired := false
	for _, x := range interfaces {
		p := s.devices[x.device]
		paired = paired || p != nil && p.rewired && x.port.MLAG != 0
	}
	var devices, ports, roles, reasons []string
	var leads []*string
	for _, x := range interfaces {
		if paired && x.port.MLAG != 0 {
			s.ports[topology.Place{Device: x.device, Port: x.port.Name}] = true
		}
		is := s.wiring.Assigned(x.device, x.port.Name)
		if is == x.was {
			continue
		}
		if is.Role != x.was.Role {
			s.ports[topology.Place{Device: x.device, Port: x.port.Name}] = true
		}
		var to *string
		if is.Device != "" {
			to = &is.Device
		}
		devices, ports = append(devices, x.device), append(ports, x.port.Name)
		roles, reasons, leads = append(roles, string(is.Role)), append(reasons, string(is.Reason)), append(leads, to)
	}
	if len(ports) > 0 {
		if _, err := s.Exec(ctx, `UPDATE infrastructure_interfaces i SET role = n.role, role_reason = n.reason, leads_to = n.leads_to
			FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS n (device, port, role, reason, leads_to)
			WHERE i.org_id = $1 AND i.infrastructure_device_id = n.device AND i.name = n.port`, s.org, devices, ports, roles, reasons, leads); err != nil {
			return fmt.Errorf("ingest: storing what ports are: %w", err)
		}
	}
	return s.resolveSTPRoots(ctx)
}

// owner returns the polled device that has a MAC on one of its interfaces, or "".
func (s *switches) owner(m identity.MAC) string { return s.owners[m] }

func (s *switches) loadInterfaces(ctx context.Context) ([]interfaceState, error) {
	rows, _ := s.Query(ctx, `SELECT infrastructure_device_id, name, if_index, description, alias, if_type, mac, coalesce(lag, ''), coalesce(mlag_id, 0), role, role_reason, coalesce(leads_to, ''), mac IS NOT NULL AND `+notItsOwn+`
		FROM infrastructure_interfaces i WHERE org_id = $1 AND `+inService("i")+` ORDER BY infrastructure_device_id COLLATE "C", if_index, name COLLATE "C"`, s.org)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (x interfaceState, err error) {
		var mac net.HardwareAddr
		err = row.Scan(&x.device, &x.port.Name, &x.port.IfIndex, &x.port.Description, &x.port.Alias, &x.port.Type, &mac, &x.port.LAG, &x.port.MLAG,
			(*string)(&x.was.Role), (*string)(&x.was.Reason), &x.was.Device, &x.foreign)
		x.port.MAC = macOf(mac)
		return x, err
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: loading the switches' ports: %w", err)
	}
	return list, nil
}

// loadStates reads what's stored of each device as a whole.
func (s *switches) loadStates(ctx context.Context, index map[string]int, switches []topology.Switch, identities []topology.Identity) error {
	type peer struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
	}
	peers := map[string][]peer{}
	var id, name string
	var neighborsAt *time.Time
	var list []peer
	rows, _ := s.Query(ctx, `SELECT infrastructure_device_id, system_name, neighbors_at, mlag_peers FROM infrastructure_state t WHERE org_id = $1 AND `+inService("t"), s.org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &neighborsAt, &list}, func() error {
		i, ok := index[id]
		if !ok {
			list = nil
			return nil // see rewire
		}
		if name != "" { // until it has said its name, what the administrator calls it has to do
			identities[i].Name = name
		}
		if neighborsAt != nil {
			switches[i].LinksRead = neighborsAt.UTC()
		}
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
			AND EXISTS (SELECT 1 FROM forwarding_polls p WHERE p.org_id = d.org_id AND p.infrastructure_device_id = d.infrastructure_device_id)`, s.org)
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

// loadLinks finds out who the neighbors are, and writes that down if it's news.
func (s *switches) loadLinks(ctx context.Context, index map[string]int, switches []topology.Switch, resolver *topology.Resolver) error {
	rows, _ := s.Query(ctx, `SELECT n.infrastructure_device_id, n.port, n.protocol, n.neighbor, n.remote_port, n.remote_port_description, n.mac, n.system_name, n.capabilities, n.addresses,
			n.last_seen, n.current, coalesce(n.remote_device_id, ''), n.remote_interface
		FROM infrastructure_neighbors n WHERE n.org_id = $1 AND `+inService("n"), s.org)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n neighborState, err error) {
		var mac net.HardwareAddr
		err = row.Scan(&n.device, &n.Port, (*string)(&n.Protocol), &n.ID, &n.RemotePort, &n.RemotePortDescription, &mac, &n.Name, &n.Capabilities, &n.Addresses,
			&n.last, &n.current, &n.remote, &n.remotePort)
		n.MAC, n.last = macOf(mac), n.last.UTC()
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
	var changed [6][]string
	var remotes []*string
	for _, n := range list {
		i, ok := index[n.device]
		if !ok {
			continue // see rewire
		}
		remote := resolver.Resolve(n.device, n.Neighbor)
		port := ""
		if remote != "" {
			port = resolver.RemotePort(remote, n.Neighbor)
		}
		link := topology.Link{Port: n.Port, Device: remote, Last: n.last}
		if at := read[table{n.device, n.Protocol}]; n.current {
			link.Last = switches[i].LinksRead
		} else if !at.IsZero() {
			link.Last = switches[i].LinksRead.Add(n.last.Sub(at)) // as long ago as by its own table
		}
		switches[i].Links = append(switches[i].Links, link)
		if remote == n.remote && port == n.remotePort {
			continue
		}
		if n.current && remote != n.remote {
			s.relabeled[topology.Place{Device: n.device, Port: n.Port}] = true // the index has what it's called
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
	runs, err := s.loadRuns(ctx, `r.infrastructure_device_id = ANY($2) AND r.mac IN (SELECT mac FROM infrastructure_interfaces i WHERE org_id = $1 AND mac IS NOT NULL AND NOT `+notItsOwn+`)`, read)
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
