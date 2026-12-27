package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// maxConnected is how many devices an access point's page lists, of those that are there and of those that were.
	maxConnected = 300
	// lately is for how long somebody counts as having been there lately.
	lately = 7 * 24 * time.Hour
)

// accessPointPlace is a port that has the devices that are connected through an access point.
type accessPointPlace struct {
	*apiv1.ListConnectedResponse_Place
	polled string // the switch, by its ID as a polled device
}

// placesSQL returns the ports that a device's neighbors have it on, if it's the access point there, and its own ones
// that have devices on them. An uplink has no devices of its own: another switch knows better where they are.
const placesSQL = `
	WITH ap AS (SELECT infrastructure_device_id AS id FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2),
	heard AS (
		SELECT n.infrastructure_device_id AS switch, coalesce(p.lag, n.port) AS port FROM infrastructure_neighbors n
			LEFT JOIN infrastructure_interfaces p ON p.org_id = $1 AND p.infrastructure_device_id = n.infrastructure_device_id AND p.name = n.port
			WHERE n.org_id = $1 AND n.current AND ` + announcedBy + `
		UNION SELECT s.infrastructure_device_id, c.port FROM ap JOIN infrastructure_state s ON s.org_id = $1 AND s.carries ? ap.id
			CROSS JOIN LATERAL jsonb_array_elements_text(s.carries -> ap.id) c (port))
	SELECT w.infrastructure_device_id, w.device_id, w.name, x.port, s.forwarding_at, false, ` + otherAccessPoints + `
	FROM heard x JOIN infrastructure_devices w ON w.org_id = $1 AND w.infrastructure_device_id = x.switch AND w.device_id IS NOT NULL
	CROSS JOIN LATERAL announced_on_port($1, x.switch, x.port, NULL) a
	LEFT JOIN infrastructure_state s ON s.org_id = $1 AND s.infrastructure_device_id = x.switch
	WHERE a.how_many = 1 AND a.access_point AND a.device_id = $2 AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i
		WHERE i.org_id = $1 AND i.infrastructure_device_id = x.switch AND i.name = x.port AND i.role = 'uplink')
	UNION ALL SELECT w.infrastructure_device_id, w.device_id, w.name, l.port, s.forwarding_at, true, '[]'
	FROM ap JOIN infrastructure_devices w ON w.org_id = $1 AND w.infrastructure_device_id = ap.id JOIN (SELECT DISTINCT infrastructure_device_id, port FROM locations WHERE org_id = $1) l USING (infrastructure_device_id)
	LEFT JOIN infrastructure_state s ON s.org_id = $1 AND s.infrastructure_device_id = ap.id
	WHERE is_access_point($1, ap.id)
	ORDER BY 6 DESC, 3, 4`

// announcedBy is true for a neighbor n that is the device $2, by what announced_on_port goes by.
const announcedBy = `(n.remote_device_id IN (SELECT id FROM ap) OR n.mac IN (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = $2)
	OR n.addresses && ARRAY(SELECT b.ip FROM bindings b WHERE b.org_id = $1 AND b.device_id = $2 AND b.closed_at IS NULL AND NOT b.contested))`

func (s *Server) accessPointPlaces(ctx context.Context, orgID, id string) ([]accessPointPlace, error) {
	rows, _ := s.pool.Query(ctx, placesSQL, orgID, id)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p accessPointPlace, err error) {
		var device, name, port string
		var read *time.Time
		var others []nameRow
		p.ListConnectedResponse_Place = &apiv1.ListConnectedResponse_Place{}
		err = row.Scan(&p.polled, &device, &name, &port, &read, &p.ItsOwn, &others)
		p.Port, p.ReadAt, p.OtherAccessPoints = portRef(device, name, port), timestamp(read), namedList(others)
		return p, err
	})
	if err != nil {
		return nil, fmt.Errorf("finding the ports of an access point: %w", err)
	}
	return list, nil
}

// isAccessPoint reports whether a device is one, even if no switch that's read hears it.
func (s *Server) isAccessPoint(ctx context.Context, orgID, id string, places []accessPointPlace) (bool, error) {
	if len(places) > 0 {
		return true, nil
	}
	var is bool
	err := s.pool.QueryRow(ctx, `SELECT coalesce((SELECT bool_or(is_access_point($1, infrastructure_device_id)) FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2),
		(SELECT type = 'WAP' FROM device_types_now WHERE org_id = $1 AND device_id = $2), false)`, orgID, id).Scan(&is)
	if err != nil {
		return false, fmt.Errorf("finding out whether it's an access point: %w", err)
	}
	return is, nil
}

// connectedSQL returns who is on some ports, and who was since $5, with how many there are of both. $2 is the access
// point, $3 and $4 are the ports. Of a device that was there several times, it's the last one that counts.
//
// History has nothing about whose port it was. So the access point has to have been heard there while the device was.
var connectedSQL = `
	WITH ap AS (SELECT infrastructure_device_id AS id FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2),
	places AS (SELECT * FROM unnest($3::text[], $4::text[]) p (switch, port)),
	heard AS (
		SELECT n.infrastructure_device_id AS switch, coalesce(p.lag, n.port) AS port, min(n.first_seen) AS since, max(CASE WHEN n.current THEN 'infinity' ELSE n.last_seen END) AS until
		FROM infrastructure_neighbors n LEFT JOIN infrastructure_interfaces p ON p.org_id = $1 AND p.infrastructure_device_id = n.infrastructure_device_id AND p.name = n.port
		WHERE n.org_id = $1 AND ` + announcedBy + ` GROUP BY 1, 2
		UNION ALL SELECT id, NULL, '-infinity', 'infinity' FROM ap WHERE is_access_point($1, id)),
	l AS (
		SELECT l.mac, l.vlan, l.infrastructure_device_id, l.port, l.since, CASE WHEN l.current THEN greatest(l.last_seen, s.forwarding_at) ELSE l.last_seen END AS last_seen, l.current
			FROM places p JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = p.switch AND l.port = p.port
			LEFT JOIN infrastructure_state s ON s.org_id = $1 AND s.infrastructure_device_id = p.switch WHERE l.current OR l.last_seen > $5
		UNION ALL SELECT h.mac, h.vlan, p.switch, h.port, h.since, h.last_seen, false
			FROM heard p JOIN location_history h ON h.org_id = $1 AND h.infrastructure_device_id = ANY (` + inventory.SameSwitch("p.switch") + `) AND h.port = coalesce(p.port, h.port)
			WHERE h.ended_at > $5 AND h.last_seen > $5 AND h.end_reason IN ('moved', 'retired') AND h.ended_at >= p.since AND h.since <= p.until),
	whose AS (
		SELECT DISTINCT ON (coalesce(m.device_id, l.mac::text)) l.*, m.device_id, i.device_id AS switch_id, i.name AS switch_name
		FROM l JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = l.infrastructure_device_id
		LEFT JOIN LATERAL (SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = l.mac AND m.address_space_id IN ('', i.address_space_id)
			ORDER BY m.address_space_id DESC LIMIT 1) m ON true
		WHERE m.device_id IS DISTINCT FROM $2
		ORDER BY coalesce(m.device_id, l.mac::text), l.current DESC, l.last_seen DESC, l.since DESC, l.vlan),
	listed AS (SELECT *, count(*) OVER (PARTITION BY current) AS many,
		row_number() OVER (PARTITION BY current ORDER BY CASE WHEN current THEN since ELSE last_seen END DESC, mac) AS n FROM whose)
	SELECT l.current, l.many, l.mac::text, l.vlan, coalesce(v.name, ''), coalesce(l.switch_id, ''), l.switch_name, l.port,
		coalesce(p.if_type = ` + radio + ` AND l.infrastructure_device_id IN (SELECT id FROM ap), false), l.since, l.last_seen,
		coalesce(l.device_id, ''), coalesce((SELECT ` + calledName + ` FROM devices d WHERE d.org_id = $1 AND d.device_id = l.device_id), ''),
		coalesce(o.switch_device_id, ''), coalesce(o.name, ''), coalesce(o.port, '')
	FROM listed l
	LEFT JOIN infrastructure_vlans v ON v.org_id = $1 AND v.infrastructure_device_id = l.infrastructure_device_id AND v.vlan = l.vlan
	LEFT JOIN infrastructure_interfaces p ON p.org_id = $1 AND p.infrastructure_device_id = l.infrastructure_device_id AND p.name = l.port
	LEFT JOIN LATERAL (SELECT x.switch_device_id, i.name, x.port FROM locations x JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = x.infrastructure_device_id
		WHERE NOT l.current AND x.org_id = $1 AND x.mac = l.mac AND x.current ORDER BY x.since DESC LIMIT 1) o ON true
	WHERE l.n <= $6 ORDER BY l.current DESC, l.n`

// ListConnected implements the service.
func (s deviceService) ListConnected(ctx context.Context, req *connect.Request[apiv1.ListConnectedRequest]) (*connect.Response[apiv1.ListConnectedResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	places, err := s.accessPointPlaces(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	if is, err := s.isAccessPoint(ctx, orgID, id, places); err != nil {
		return nil, err
	} else if !is {
		return nil, refuse(connect.CodeFailedPrecondition, "this device isn't an access point, as far as anybody knows")
	}
	resp := &apiv1.ListConnectedResponse{}
	switches, ports := []string{}, []string{}
	for _, p := range places {
		resp.Places = append(resp.Places, p.ListConnectedResponse_Place)
		switches, ports = append(switches, p.polled), append(ports, p.GetPort().GetPort())
	}
	rows, _ := s.pool.Query(ctx, connectedSQL, orgID, id, switches, ports, s.now().Add(-lately), maxConnected)
	var elsewhere []socket
	if _, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		c := &apiv1.ListConnectedResponse_Connected{Device: &apiv1.Named{}, Port: portRef("", "", "")}
		var current bool
		var many, vlan uint32
		var since, last time.Time
		var now socket
		var nowName string
		err := row.Scan(&current, &many, &c.Mac, &vlan, &c.VlanName, &c.Port.Device.Id, &c.Port.Device.Name, &c.Port.Port, &c.OnRadio, &since, &last,
			&c.Device.Id, &c.Device.Name, &now.device, &nowName, &now.port)
		c.Since, c.LastSeenAt = timestamp(&since), timestamp(&last)
		if vlan != 0 {
			c.Vlan = &vlan
		}
		if now.port != "" {
			c.NowOn = portRef(now.device, nowName, now.port)
			elsewhere = append(elsewhere, now)
		}
		if current {
			resp.Now, resp.NowCount = append(resp.Now, c), many
		} else {
			resp.Lately, resp.LatelyCount = append(resp.Lately, c), many
		}
		return struct{}{}, err
	}); err != nil {
		return nil, fmt.Errorf("reading who is connected through an access point: %w", err)
	}
	through, err := s.behind(ctx, orgID, elsewhere)
	if err != nil {
		return nil, err
	}
	var whose []string
	for _, c := range resp.GetLately() {
		whose = append(whose, c.GetDevice().GetId())
	}
	where, err := s.whereabouts(ctx, orgID, whose...)
	if err != nil {
		return nil, err
	}
	var on []vlanAt
	var ids []string
	all := slices.Concat(resp.GetNow(), resp.GetLately())
	for _, c := range all {
		on = append(on, vlanAt{c.GetPort().GetDevice().GetId(), c.GetVlan()})
		ids = append(ids, c.GetDevice().GetId())
	}
	about, err := inBrief(ctx, s.pool, orgID, ids, caller(ctx).role == roleAdmin)
	if err != nil {
		return nil, err
	}
	wifi, err := s.wifiNames(ctx, orgID, on...)
	if err != nil {
		return nil, err
	}
	var itself apWifi
	if err := s.pool.QueryRow(ctx, ownNames, orgID, id).Scan(new(bool), &itself.names, &itself.complete); err != nil {
		return nil, fmt.Errorf("reading what an access point says its Wi-Fi is called: %w", err)
	}
	for _, c := range all {
		called := wifi[vlanAt{c.GetPort().GetDevice().GetId(), c.GetVlan()}].only(itself)
		c.WifiNames, c.LearnedWifiNames, c.TaughtWifiNames, c.About = called.said, called.learned, called.taught, about[c.GetDevice().GetId()]
	}
	for _, c := range resp.GetLately() {
		if c.GetNowOn() != nil {
			there := through[socketOf(c.GetNowOn())]
			c.NowBehind, c.NowOn.SomewhereBehind = there.through(c.GetDevice().GetId()), where.somewhereBehind(c.GetDevice().GetId(), socketOf(c.GetNowOn()), there)
		}
	}
	return connect.NewResponse(resp), nil
}
