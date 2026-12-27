package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

const (
	// maxLocations is how many places a device's page lists.
	maxLocations = 300
	// maxAttached is how many devices a port lists. There can be hundreds behind an access point,
	// and a search finds them all.
	maxAttached = 20
)

// calledName is what to call a device d in a query, or NULL. Most devices on a new network have no name.
// Then it's the address that it has now, or its MAC address, or the last address that it had.
const calledName = called.Name

// radio is the type of an interface that's a radio, ieee80211. Many access points say of theirs that it's Ethernet.
const radio = "71"

// locationsSQL returns where a device is and was, newest first. A location goes by MAC address, and
// that's whose device it is now where the switch is.
var locationsSQL = `
		WITH l AS (
			SELECT org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, NULL::timestamptz AS ended_at, last_seen, current, exact FROM locations
				WHERE org_id = $1 AND mac = ANY (ARRAY(SELECT mac FROM device_macs WHERE org_id = $1 AND device_id = $2))
			UNION ALL SELECT org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, ended_at, last_seen, false, exact FROM location_history
				WHERE org_id = $1 AND mac = ANY (ARRAY(SELECT mac FROM device_macs WHERE org_id = $1 AND device_id = $2)) AND end_reason <> 'infrastructure')
		SELECT l.mac::text, l.vlan, coalesce(v.name, ''), l.infrastructure_device_id, l.switch_device_id, CASE WHEN l.switch_device_id = '' THEN '' ELSE coalesce(i.name, l.infrastructure_device_id) END, l.port, l.since, l.ended_at,
			CASE WHEN l.current THEN greatest(l.last_seen, s.forwarding_at) ELSE l.last_seen END, l.current, coalesce(p.if_type = ` + radio + `, false), l.ended_at IS NOT NULL AND NOT coalesce(l.exact, true),
			CASE WHEN l.ended_at IS NULL THEN coalesce(is_access_point($1, l.infrastructure_device_id), false) ELSE false END,
			CASE WHEN ` + inventory.SeenSinceUp("l", "r") + ` THEN coalesce(r.speed, 0) ELSE 0 END::text, CASE WHEN ` + inventory.SeenSinceUp("l", "r") + ` THEN coalesce(r.duplex, '') ELSE '' END, coalesce(r.description, '')
		FROM l LEFT JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = l.infrastructure_device_id
		LEFT JOIN infrastructure_state s ON s.org_id = $1 AND s.infrastructure_device_id = l.infrastructure_device_id
		LEFT JOIN infrastructure_vlans v ON v.org_id = $1 AND v.infrastructure_device_id = l.infrastructure_device_id AND v.vlan = l.vlan
		LEFT JOIN infrastructure_interfaces p ON p.org_id = $1 AND p.infrastructure_device_id = l.infrastructure_device_id AND p.name = l.port
		-- Nobody needs that of where it was before, and there can be thousands of those.
		LEFT JOIN LATERAL (SELECT * FROM (` + inventory.PortRuns("l") + `) runs WHERE l.ended_at IS NULL) r ON true
		WHERE i.address_space_id IS NULL OR EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.mac = l.mac AND m.device_id = $2 AND (m.address_space_id = i.address_space_id
			OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = l.mac AND o.address_space_id = i.address_space_id)))
		ORDER BY l.ended_at DESC NULLS FIRST, l.since DESC, l.mac, l.vlan LIMIT $3`

// locations fills in where the device is plugged in, and where it was.
func (s *Server) locations(ctx context.Context, orgID string, d *apiv1.Device) error {
	rows, err := s.pool.Query(ctx, locationsSQL, orgID, d.GetDeviceId(), maxLocations)
	if err != nil {
		return fmt.Errorf("reading locations: %w", err)
	}
	on := map[string]map[string][]*apiv1.Device_Location{} // the ones that last, by switch and port
	var mac, vlanName, polledID, switchID, switchName, port, speed, duplex, description string
	var vlan uint32
	var since, last time.Time
	var ended *time.Time
	var current, onRadio, wasBehind, onAccessPoint bool
	if _, err := pgx.ForEachRow(rows, []any{&mac, &vlan, &vlanName, &polledID, &switchID, &switchName, &port, &since, &ended, &last, &current, &onRadio, &wasBehind, &onAccessPoint, &speed, &duplex, &description}, func() error {
		l := &apiv1.Device_Location{
			Port: portRef(switchID, switchName, port), VlanName: vlanName, Mac: mac, From: timestamp(&since), To: timestamp(ended), LastSeenAt: timestamp(&last), Current: current,
			OnAccessPoint: onAccessPoint, OnRadio: onAccessPoint && onRadio, Duplex: duplex, PortDescription: description,
		}
		if _, err := fmt.Sscan(speed, &l.SpeedBps); err != nil {
			return fmt.Errorf("the speed of a port: %w", err)
		}
		l.Port.SomewhereBehind = wasBehind
		if vlan != 0 {
			l.Vlan = new(uint32)
			*l.Vlan = vlan
		}
		d.Locations = append(d.Locations, l)
		if ended == nil {
			if on[polledID] == nil {
				on[polledID] = map[string][]*apiv1.Device_Location{}
			}
			on[polledID][port] = append(on[polledID][port], l)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("reading locations: %w", err)
	}
	neighbors, err := s.neighbors(ctx, s.pool, orgID, slices.Collect(maps.Keys(on))...)
	if err != nil {
		return err
	}
	var places []socket
	for _, ports := range on {
		for _, list := range ports {
			places = append(places, socketOf(list[0].GetPort()))
		}
	}
	through, err := s.behind(ctx, orgID, places)
	if err != nil {
		return err
	}
	where, err := s.whereabouts(ctx, orgID, d.GetDeviceId())
	if err != nil {
		return err
	}
	var vlans []vlanAt
	for _, ports := range on {
		for _, list := range ports {
			for _, l := range list {
				vlans = append(vlans, vlanAt{l.GetPort().GetDevice().GetId(), l.GetVlan()})
			}
		}
	}
	wifi, err := s.wifiNames(ctx, orgID, vlans...)
	if err != nil {
		return err
	}
	said, err := s.saidWifi(ctx, orgID, places)
	if err != nil {
		return err
	}
	for id, ports := range on {
		for port, list := range ports {
			for _, l := range list {
				l.Neighbors = neighbors[id][port]
				there := through[socketOf(l.GetPort())]
				l.Behind, l.SeveralOnPort = there.through(d.GetDeviceId()), there.several
				l.Port.SomewhereBehind = where.somewhereBehind(d.GetDeviceId(), socketOf(l.GetPort()), there)
				l.Port.Crowded = l.GetPort().GetSomewhereBehind() && there.crowded
				l.Port.NothingBetween = l.GetPort().GetSomewhereBehind() && !there.leadsOn
				if l.GetBehind() != nil || l.GetSeveralOnPort() || l.GetOnAccessPoint() || l.GetPort().GetSomewhereBehind() || there.somewhereBehind(d.GetDeviceId()) {
					l.SpeedBps, l.Duplex, l.PortDescription = 0, "", "" // that's about whatever is in between
				}
				if l.GetCurrent() && (l.GetBehind().GetAccessPoint() || l.GetSeveralOnPort() || l.GetOnAccessPoint()) {
					ap := said[socketOf(l.GetPort())]
					called := wifi[vlanAt{l.GetPort().GetDevice().GetId(), l.GetVlan()}].only(ap)
					l.WifiNames, l.LearnedWifiNames, l.TaughtWifiNames = called.said, called.learned, called.taught
					l.AccessPointWifiNames, l.MoreAccessPointWifiNames = ap.names, len(ap.names) > 0 && !ap.complete
				}
			}
		}
	}
	return s.powerOf(ctx, orgID, d, on)
}

func portRef(id, name, port string) *apiv1.PortRef {
	return &apiv1.PortRef{Device: &apiv1.Named{Id: id, Name: name}, Port: port}
}

// whoseNeighbor is the device in the inventory that a neighbor n is, on a port p of the switch w. It goes by the MAC that it
// announces for itself, or for its own port, as many phones do. The switch has to have that MAC on the port as well.
const whoseNeighbor = `SELECT m.device_id FROM device_macs m
	WHERE m.org_id = n.org_id AND m.mac IN (n.mac, n.port_mac) AND m.address_space_id IN ('', w.address_space_id)
		AND EXISTS (SELECT 1 FROM forwarding_runs f WHERE f.org_id = n.org_id AND f.infrastructure_device_id = n.infrastructure_device_id AND f.mac = m.mac AND f.port IN (n.port, p.lag) AND f.last_at IS NULL)
	ORDER BY m.mac = n.mac DESC, m.address_space_id DESC LIMIT 1`

// neighbors returns who announces themselves on the ports of polled devices now, by device and port.
// Those on the members of a LAG are also on the LAG.
func (s *Server) neighbors(ctx context.Context, q db.Querier, orgID string, polledIDs ...string) (map[string]map[string][]*apiv1.Neighbor, error) {
	return s.neighborsOn(ctx, q, orgID, func(string, string) bool { return true }, polledIDs...)
}

// neighborsOn is the same for whoever only shows some ports: it doesn't look for the devices on others.
func (s *Server) neighborsOn(ctx context.Context, q db.Querier, orgID string, shown func(polledID, port string) bool, polledIDs ...string) (map[string]map[string][]*apiv1.Neighbor, error) {
	rows, err := q.Query(ctx, `
		SELECT n.infrastructure_device_id, n.port, coalesce(p.lag, ''), n.protocol, n.system_name, n.description, n.capabilities, n.remote_port, n.remote_port_description, coalesce(n.mac::text, ''),
			ARRAY(SELECT host(a) FROM unnest(n.addresses) a), w.address_space_id, n.last_seen, coalesce(r.device_id, ''), coalesce(r.name, ''), n.remote_interface,
			coalesce(d.device_id, ''), coalesce(`+calledName+`, ''), n.med,
			-- What's only from its description says nothing about whose word this is.
			EXISTS (SELECT 1 FROM device_facts f WHERE f.org_id = n.org_id AND f.device_id = d.device_id AND f.clue = '`+classify.ClueNeighbor+`'
				AND jsonb_path_exists(f.reasons, '$[*] ? (@.rule starts with "`+classify.ToldOverMED+`" && !(@.overruled == true))'))
		FROM infrastructure_neighbors n
		JOIN infrastructure_devices w ON w.org_id = n.org_id AND w.infrastructure_device_id = n.infrastructure_device_id
		LEFT JOIN infrastructure_interfaces p ON p.org_id = n.org_id AND p.infrastructure_device_id = n.infrastructure_device_id AND p.name = n.port
		LEFT JOIN infrastructure_devices r ON r.org_id = n.org_id AND r.infrastructure_device_id = n.remote_device_id
		LEFT JOIN LATERAL (`+whoseNeighbor+`) k ON n.remote_device_id IS NULL
		LEFT JOIN devices d ON d.org_id = n.org_id AND d.device_id = k.device_id
		WHERE n.org_id = $1 AND n.infrastructure_device_id = ANY ($2) AND n.current
		ORDER BY n.port COLLATE "C", n.protocol DESC, n.neighbor COLLATE "C", n.remote_port COLLATE "C"`, orgID, polledIDs)
	if err != nil {
		return nil, fmt.Errorf("reading neighbors: %w", err)
	}
	out := map[string]map[string][]*apiv1.Neighbor{}
	for _, id := range polledIDs {
		out[id] = map[string][]*apiv1.Neighbor{}
	}
	var unread []*apiv1.Neighbor
	var announcers []announcer
	_, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		var n apiv1.Neighbor
		var space, polledID, port, lag, remoteID, remoteName, remotePort, knownID, knownName string
		var last time.Time
		var med *topology.MED
		var own bool
		err := row.Scan(&polledID, &port, &lag, &n.Protocol, &n.Name, &n.Description, &n.Capabilities, &n.Port, &n.PortDescription, &n.Mac, &n.Ips, &space, &last, &remoteID, &remoteName, &remotePort, &knownID, &knownName, &med, &own)
		n.LastSeenAt = timestamp(&last)
		if knownID != "" {
			n.Known = &apiv1.Named{Id: knownID, Name: knownName}
		}
		if remoteID != "" {
			n.Device = portRef(remoteID, remoteName, remotePort)
		}
		if med != nil {
			n.Med = &apiv1.Neighbor_Med{
				DeviceClass: uint32(med.Class), Maker: med.Maker, Model: med.Model, HardwareRevision: med.Hardware, FirmwareRevision: med.Firmware, //nolint:gosec // 0 to 4
				SoftwareRevision: med.Software, SerialNumber: med.Serial, AssetId: med.Asset, ItsOwn: own,
			}
		}
		if err != nil {
			return struct{}{}, err
		}
		// The MAC address that a switch announces is often on none of the ports.
		if remoteID == "" && knownID == "" && saysItsGear(n.GetCapabilities(), n.GetMed().GetDeviceClass()) && (shown(polledID, port) || lag != "" && shown(polledID, lag)) {
			unread, announcers = append(unread, &n), append(announcers, announcer{space, n.GetMac(), n.GetIps()})
		}
		on := out[polledID]
		on[port] = append(on[port], &n)
		if lag != "" {
			on[lag] = append(on[lag], &n)
		}
		return struct{}{}, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading neighbors: %w", err)
	}
	known, err := whoAnnounces(ctx, q, orgID, announcers)
	for i, d := range known {
		unread[i].Known = d
	}
	return out, err
}

// GetSwitch implements the service.
func (s deviceService) GetSwitch(ctx context.Context, req *connect.Request[apiv1.GetSwitchRequest]) (*connect.Response[apiv1.GetSwitchResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetSwitchResponse{Device: &apiv1.Named{Id: id}}
	var polledID string
	var answered, portsAt, hostsAt, started *time.Time
	var stpFresh bool
	var stpTCAt, stpOlderAt *time.Time
	var stpRootPrio *int32
	var stpIsRoot, stpMultiple bool
	var stpRootMAC, stpRootPort, stpRootDevID, stpRootName string
	err = s.pool.QueryRow(ctx, `
		SELECT d.infrastructure_device_id, d.name, coalesce(s.system_name, ''), coalesce(s.description, ''), coalesce(s.location, ''), coalesce(s.contact, ''),
			s.answered_at, s.interfaces_at, s.forwarding_at, s.started_at,
			coalesce(s.stp_read_at IS NOT NULL AND s.stp_checked_at = s.interfaces_at
				AND s.stp_read_at >= $3::timestamptz - $4::interval
				AND s.answered_at >= $3::timestamptz - greatest($4::interval, 3 * least(sn.topology_every, sn.fdb_every, sn.neighbors_every)), false),
			CASE WHEN s.stp_read_at < s.interfaces_at OR s.stp_read_at < $3::timestamptz - $5::interval THEN s.stp_read_at END,
			coalesce(s.stp_is_root, false), coalesce(s.stp_root_mac::text, ''), s.stp_root_priority, coalesce(s.stp_root_port, ''),
			s.stp_topology_changed_at, coalesce(s.stp_multiple_trees, false), coalesce(r.device_id, ''), coalesce(r.name, '')
		FROM infrastructure_devices d LEFT JOIN infrastructure_state s USING (org_id, infrastructure_device_id)
		LEFT JOIN infrastructure_snmp sn USING (org_id, infrastructure_device_id)
		LEFT JOIN infrastructure_devices r ON r.org_id = d.org_id AND r.infrastructure_device_id = s.stp_root_infrastructure_device_id
		WHERE d.org_id = $1 AND d.device_id = $2`, orgID, id, s.now(), quietSwitch, stpNow).
		Scan(&polledID, &resp.Device.Name, &resp.SystemName, &resp.Description, &resp.Location, &resp.Contact, &answered, &portsAt, &hostsAt, &started,
			&stpFresh, &stpOlderAt, &stpIsRoot, &stpRootMAC, &stpRootPrio, &stpRootPort, &stpTCAt, &stpMultiple, &stpRootDevID, &stpRootName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, refuse(connect.CodeFailedPrecondition, "this device isn't a switch that's polled")
	}
	if err != nil {
		return nil, fmt.Errorf("reading a switch: %w", err)
	}
	resp.AnsweredAt, resp.PortsReadAt, resp.HostsReadAt, resp.StartedAt = timestamp(answered), timestamp(portsAt), timestamp(hostsAt), timestamp(started)
	if stpFresh {
		st := &apiv1.GetSwitchResponse_SpanningTree{
			IsRoot:            stpIsRoot,
			RootMac:           stpRootMAC,
			RootPort:          stpRootPort,
			TopologyChangedAt: timestamp(stpTCAt),
			MultipleTrees:     stpMultiple,
			ReadAt:            timestamp(stpOlderAt),
		}
		if stpRootPrio != nil && *stpRootPrio >= 0 {
			v := uint32(*stpRootPrio) //nolint:gosec // bounded >= 0
			st.RootPriority = &v
		}
		if stpRootDevID != "" || stpRootName != "" {
			st.Root = &apiv1.Named{Id: stpRootDevID, Name: stpRootName}
		}
		resp.SpanningTree = st
	}

	rows, err := s.pool.Query(ctx, `SELECT vlan, name FROM infrastructure_vlans WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY vlan`, orgID, polledID)
	if err != nil {
		return nil, fmt.Errorf("reading a switch's VLANs: %w", err)
	}
	if resp.Vlans, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.GetSwitchResponse_Vlan, error) {
		v := &apiv1.GetSwitchResponse_Vlan{}
		return v, row.Scan(&v.Id, &v.Name)
	}); err != nil {
		return nil, fmt.Errorf("reading a switch's VLANs: %w", err)
	}
	own, err := addressesInVLANs(ctx, s.pool, orgID, "", polledID)
	if err != nil {
		return nil, err
	}
	for _, v := range resp.GetVlans() {
		for _, a := range own[v.GetId()] {
			v.Addresses = append(v.Addresses, &apiv1.GetSwitchResponse_VlanAddress{Address: a.address.String(), Down: a.down})
		}
	}
	rows, err = s.pool.Query(ctx, `SELECT class, unit, coalesce(contained_in, 0), name, description, model, serial_number, software_version, firmware_version,
			coalesce((SELECT object_id FROM infrastructure_state s WHERE s.org_id = $1 AND s.infrastructure_device_id = $2), '')
		FROM infrastructure_units WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY unit`, orgID, polledID)
	if err != nil {
		return nil, fmt.Errorf("reading what a switch is made of: %w", err)
	}
	if resp.Units, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.GetSwitchResponse_Unit, error) {
		u := &apiv1.GetSwitchResponse_Unit{}
		var objectID string
		err := row.Scan(&u.Kind, &u.Number, &u.Within, &u.Name, &u.Description, &u.Model, &u.SerialNumber, &u.SoftwareVersion, &u.FirmwareVersion, &objectID)
		if name, part := classify.UnitModel(objectID, u.GetModel(), u.GetDescription()); name != "" && part != "" {
			u.Model = name + " (" + part + ")"
		}
		return u, err
	}); err != nil {
		return nil, fmt.Errorf("reading what a switch is made of: %w", err)
	}
	if err := s.ports(ctx, orgID, polledID, stpFresh, resp); err != nil {
		return nil, err
	}
	if resp.PowerUnits, err = s.powerUnits(ctx, orgID, polledID); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

var portRoles = map[string]apiv1.GetSwitchResponse_Role{
	"edge": apiv1.GetSwitchResponse_ROLE_EDGE, "uplink": apiv1.GetSwitchResponse_ROLE_UPLINK,
}

var bases = map[string]apiv1.Since_Basis{"start": apiv1.Since_BASIS_SWITCH_STARTED, "first": apiv1.Since_BASIS_FIRST_READ}

// sinceWhen returns when something came into its state, or nil if nothing is known about that. basis is
// why there's no first moment, and only matters then.
func sinceWhen(after, by *time.Time, basis string) *apiv1.Since {
	if by == nil {
		return nil
	}
	s := &apiv1.Since{After: timestamp(after), By: timestamp(by)}
	if after == nil {
		s.Basis = bases[basis]
	}
	return s
}

// ports fills in a switch's ports, and what's on them.
func (s *Server) ports(ctx context.Context, orgID, polledID string, stpFresh bool, resp *apiv1.GetSwitchResponse) error {
	neighbors, err := s.neighbors(ctx, s.pool, orgID, polledID)
	if err != nil {
		return err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT p.name, p.description, p.alias, p.physical, coalesce(p.lag, ''), p.admin_status, p.oper_status, p.speed_bps::text, p.pvid, p.tagged_vlans, p.untagged_vlans,
			p.role, p.role_reason, coalesce(t.device_id, ''), coalesce(t.name, ''), p.duplex, s.link_after, s.link_by, coalesce(s.link_basis, ''), s.enabled_after, s.enabled_by,
			-- Some say that a port blocks if nothing is plugged into it.
			CASE WHEN $3 AND st.state IS NOT NULL AND (st.state <> 'blocking' OR p.oper_status = 'up') THEN st.state ELSE '' END,
			CASE WHEN $3 AND st.since > st.first_read THEN st.since END,
			coalesce($3 AND st.is_root_port, false),
			coalesce(p.leads_on, false) AND p.role = 'edge', p.by_crowd
		FROM infrastructure_interfaces p LEFT JOIN infrastructure_devices t ON t.org_id = p.org_id AND t.infrastructure_device_id = p.leads_to
		LEFT JOIN port_states s ON s.org_id = p.org_id AND s.infrastructure_device_id = p.infrastructure_device_id AND s.port = p.name
		LEFT JOIN stp_port_states st ON st.org_id = p.org_id AND st.infrastructure_device_id = p.infrastructure_device_id AND st.port = p.name AND st.missing_since IS NULL
		WHERE p.org_id = $1 AND p.infrastructure_device_id = $2 ORDER BY p.if_index, p.name COLLATE "C"`, orgID, polledID, stpFresh)
	if err != nil {
		return fmt.Errorf("reading a switch's ports: %w", err)
	}
	byName := map[string]*apiv1.GetSwitchResponse_Port{}
	if resp.Ports, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.GetSwitchResponse_Port, error) {
		p := &apiv1.GetSwitchResponse_Port{}
		var speed, role, leadsID, leadsName, basis, stpState string
		var after, by, enabledAfter, enabledBy, stpSince *time.Time
		var stpRootPort bool
		err := row.Scan(&p.Name, &p.Description, &p.Alias, &p.Physical, &p.Lag, &p.AdminStatus, &p.Status, &speed, &p.Pvid, &p.TaggedVlans, &p.UntaggedVlans,
			&role, &p.RoleReason, &leadsID, &leadsName, &p.Duplex, &after, &by, &basis, &enabledAfter, &enabledBy,
			&stpState, &stpSince, &stpRootPort, &p.LeadsOn, &p.Crowded)
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Sscan(speed, &p.SpeedBps); err != nil {
			return nil, fmt.Errorf("the speed of a port: %w", err)
		}
		p.Role, p.Neighbors = portRoles[role], neighbors[polledID][p.Name]
		p.Crowded = p.GetCrowded() && p.GetLeadsOn()
		p.LinkSince, p.AdminStatusSince = sinceWhen(after, by, basis), sinceWhen(enabledAfter, enabledBy, "first")
		if leadsID != "" {
			p.LeadsTo = &apiv1.Named{Id: leadsID, Name: leadsName}
		}
		if stpState != "" {
			p.SpanningTree = &apiv1.GetSwitchResponse_PortSpanningTree{
				State:    stpState,
				Since:    timestamp(stpSince),
				RootPort: stpRootPort,
			}
		}
		byName[p.Name] = p
		return p, nil
	}); err != nil {
		return fmt.Errorf("reading a switch's ports: %w", err)
	}

	rows, err = s.pool.Query(ctx, `
		WITH l AS (
			SELECT l.*, o.device_id, row_number() OVER (PARTITION BY l.port ORDER BY l.current DESC, l.last_seen DESC, l.mac, l.vlan) AS n
			FROM locations l JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = $2
			LEFT JOIN LATERAL (SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = l.mac AND m.address_space_id IN ('', i.address_space_id)
				ORDER BY m.address_space_id DESC LIMIT 1) o ON true
			WHERE l.org_id = $1 AND l.infrastructure_device_id = $2),
		here AS (SELECT port, count(DISTINCT coalesce(device_id, mac::text)) AS devices FROM l WHERE current GROUP BY port)
		SELECT l.port, l.mac::text, l.vlan, l.current, CASE WHEN l.current THEN greatest(l.last_seen, s.forwarding_at) ELSE l.last_seen END, coalesce(here.devices, 0),
			coalesce(d.device_id, ''), coalesce(`+calledName+`, ''), l.exact
		FROM l LEFT JOIN here USING (port)
		LEFT JOIN infrastructure_state s ON s.org_id = $1 AND s.infrastructure_device_id = $2
		LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = l.device_id
		WHERE l.n <= $3 ORDER BY l.port COLLATE "C", l.n`, orgID, polledID, maxAttached)
	if err != nil {
		return fmt.Errorf("reading what's on a switch's ports: %w", err)
	}
	var port, mac, id, name string
	var vlan, here uint32
	var current bool
	var exact *bool
	var last time.Time
	if _, err := pgx.ForEachRow(rows, []any{&port, &mac, &vlan, &current, &last, &here, &id, &name, &exact}, func() error {
		p := byName[port]
		if p == nil {
			return nil // the port is gone
		}
		a := &apiv1.GetSwitchResponse_Attached{Device: &apiv1.Named{Id: id, Name: name}, Mac: mac, Current: current, LastSeenAt: timestamp(&last), SomewhereBehind: p.GetLeadsOn()}
		if exact != nil {
			a.SomewhereBehind = !*exact
		}
		if vlan != 0 {
			a.Vlan = new(uint32)
			*a.Vlan = vlan
		}
		p.Attached, p.AttachedCount = append(p.Attached, a), here
		return nil
	}); err != nil {
		return fmt.Errorf("reading what's on a switch's ports: %w", err)
	}
	if err := s.pluggedIn(ctx, s.pool, orgID, map[string]map[string]*apiv1.GetSwitchResponse_Port{polledID: byName}); err != nil {
		return err
	}
	all := make([]onSwitch, len(resp.GetPorts()))
	var ids []string
	for i, p := range resp.GetPorts() {
		all[i] = onSwitch{polledID, p.GetName()}
		for _, a := range p.GetAttached() {
			ids = append(ids, a.GetDevice().GetId())
		}
	}
	about, err := inBrief(ctx, s.pool, orgID, ids, caller(ctx).role == roleAdmin)
	if err != nil {
		return err
	}
	for _, p := range resp.GetPorts() {
		for _, a := range p.GetAttached() {
			a.About = about[a.GetDevice().GetId()]
		}
	}
	known, err := s.portHealth(ctx, orgID, all)
	for at, h := range known {
		byName[at.port].Errors, byName[at.port].Power = h.errors, h.power
	}
	return err
}
