package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	// longestWifiName is how many bytes the name of a Wi-Fi has at most, by IEEE 802.11.
	longestWifiName = 32
	maxWifiNames    = 1000
)

func listWifiNames(ctx context.Context, q db.Querier, orgID string) ([]*apiv1.WifiName, error) {
	rows, _ := q.Query(ctx, `SELECT w.site_id, s.name, w.vlan, w.name, w.created_at FROM wifi_names w JOIN sites s USING (org_id, site_id)
		WHERE w.org_id = $1 ORDER BY lower(s.name), w.site_id, w.vlan, w.name COLLATE "C"`, orgID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.WifiName, error) {
		n := &apiv1.WifiName{Site: &apiv1.Named{}}
		var created time.Time
		err := row.Scan(&n.Site.Id, &n.Site.Name, &n.Vlan, &n.Name, &created)
		n.CreatedAt = timestamp(&created)
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing the names of Wi-Fi: %w", err)
	}
	return list, nil
}

// wifiFacts is what the log of changes says about one.
func wifiFacts(n *apiv1.WifiName) map[string]any {
	return map[string]any{"site": n.GetSite().GetName(), "vlan": strconv.FormatUint(uint64(n.GetVlan()), 10)}
}

// AddWifiName implements the service.
func (s settingsService) AddWifiName(ctx context.Context, req *connect.Request[apiv1.AddWifiNameRequest]) (*connect.Response[apiv1.AddWifiNameResponse], error) {
	who, name, vlan := caller(ctx), strings.TrimSpace(req.Msg.GetName()), req.Msg.GetVlan()
	switch {
	case vlan < 1 || vlan > 4094:
		return nil, refuse(connect.CodeInvalidArgument, "a VLAN has a number from 1 to 4094")
	case !printable(name, longestWifiName) || len(name) > longestWifiName:
		return nil, refuse(connect.CodeInvalidArgument, "the name of a Wi-Fi is one line of up to %d bytes, which is as many letters without accents", longestWifiName)
	}
	n := &apiv1.WifiName{Vlan: vlan, Name: name}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		site, err := getSite(ctx, tx, who.orgID, req.Msg.GetSiteId())
		if err != nil {
			return err
		}
		n.Site = &apiv1.Named{Id: site.GetSiteId(), Name: site.GetName()}
		all, err := listWifiNames(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		if len(all) >= maxWifiNames {
			return refuse(connect.CodeFailedPrecondition, "there are %d of them already; remove some first", len(all))
		}
		if slices.ContainsFunc(all, func(o *apiv1.WifiName) bool {
			return o.GetSite().GetId() == site.GetSiteId() && o.GetVlan() == vlan && o.GetName() == name
		}) {
			return refuse(connect.CodeAlreadyExists, "VLAN %d has that name already", vlan)
		}
		var created time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ($1, $2, $3, $4) RETURNING created_at`, who.orgID, site.GetSiteId(), vlan, name).Scan(&created); err != nil {
			return fmt.Errorf("adding the name of a Wi-Fi: %w", err)
		}
		n.CreatedAt = timestamp(&created)
		return s.record(ctx, tx, logged{"wifi_name.added", name, name, wifiFacts(n)})
	})
	if err != nil {
		return nil, err
	}
	s.wifiSoon()
	s.log.InfoContext(ctx, "added the name of a Wi-Fi", "site", n.GetSite().GetId(), "vlan", vlan, "by", who.id)
	return connect.NewResponse(&apiv1.AddWifiNameResponse{WifiName: n}), nil
}

// RemoveWifiName implements the service.
func (s settingsService) RemoveWifiName(ctx context.Context, req *connect.Request[apiv1.RemoveWifiNameRequest]) (*connect.Response[apiv1.RemoveWifiNameResponse], error) {
	who, siteID, vlan, name := caller(ctx), req.Msg.GetSiteId(), req.Msg.GetVlan(), req.Msg.GetName()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		all, err := listWifiNames(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(o *apiv1.WifiName) bool {
			return o.GetSite().GetId() == siteID && o.GetVlan() == vlan && o.GetName() == name
		})
		if i < 0 {
			return refuse(connect.CodeNotFound, "that name isn't in the list")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM wifi_names WHERE org_id = $1 AND site_id = $2 AND vlan = $3 AND name = $4`, who.orgID, siteID, vlan, name); err != nil {
			return fmt.Errorf("removing the name of a Wi-Fi: %w", err)
		}
		return s.record(ctx, tx, logged{"wifi_name.removed", name, name, wifiFacts(all[i])})
	})
	if err != nil {
		return nil, err
	}
	s.wifiSoon()
	s.log.InfoContext(ctx, "removed the name of a Wi-Fi", "site", siteID, "vlan", vlan, "by", who.id)
	return connect.NewResponse(&apiv1.RemoveWifiNameResponse{}), nil
}

// vlanAt is a VLAN of a switch, which goes by its ID as a device.
type vlanAt struct {
	device string
	vlan   uint32
}

// calledWifi is what the Wi-Fi of a VLAN is called: by people, by the sign-ins of devices in it, and by access points.
type calledWifi struct{ said, learned, taught []string }

// apWifi is what an access point says its Wi-Fi is called, and whether that's all of it.
type apWifi struct {
	names    []string
	complete bool
}

// only returns the names that somebody can be on who's connected through the access point.
func (c calledWifi) only(ap apWifi) calledWifi {
	if !ap.complete {
		return c
	}
	other := func(name string) bool { return !slices.Contains(ap.names, name) }
	return calledWifi{slices.DeleteFunc(slices.Clone(c.said), other), slices.DeleteFunc(slices.Clone(c.learned), other), slices.DeleteFunc(slices.Clone(c.taught), other)}
}

// wifiNames returns that for VLANs of switches, by the sites that the switches are at.
func (s *Server) wifiNames(ctx context.Context, orgID string, places ...vlanAt) (map[vlanAt]calledWifi, error) {
	devices, vlans := []string{}, []uint32{}
	for _, p := range places {
		if p.device != "" && p.vlan != 0 {
			devices, vlans = append(devices, p.device), append(vlans, p.vlan)
		}
	}
	if len(devices) == 0 {
		return nil, nil
	}
	// Each VLAN is asked about by itself, or else the view would go through all sign-ins.
	rows, _ := s.pool.Query(ctx, `SELECT x.device, x.vlan, coalesce(said.names, '{}'), coalesce(learned.names, '{}'), coalesce(learned.taught, '{}')
		FROM (SELECT DISTINCT * FROM unnest($2::text[], $3::integer[]) x (device, vlan)) x JOIN infrastructure_devices i ON i.org_id = $1 AND i.device_id = x.device
		CROSS JOIN LATERAL (SELECT array_agg(w.name ORDER BY w.name COLLATE "C") AS names FROM wifi_names w WHERE w.org_id = $1 AND w.site_id = i.site_id AND w.vlan = x.vlan) said
		CROSS JOIN LATERAL (SELECT array_agg(w.name ORDER BY w.name COLLATE "C") FILTER (WHERE w.signed) AS names, array_agg(w.name ORDER BY w.name COLLATE "C") FILTER (WHERE w.taught) AS taught FROM wifi_learned w WHERE w.org_id = $1 AND w.site_id = i.site_id AND w.vlan = x.vlan) learned`, orgID, devices, vlans)
	names := map[vlanAt]calledWifi{}
	var at vlanAt
	var said, learned, taught []string
	if _, err := pgx.ForEachRow(rows, []any{&at.device, &at.vlan, &said, &learned, &taught}, func() error {
		names[at] = calledWifi{slices.Clone(said), slices.Clone(learned), slices.Clone(taught)}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading the names of Wi-Fi: %w", err)
	}
	return names, nil
}

// ownNames returns whether a device is polled, and what it says its Wi-Fi is called, with whether that's all of it.
const ownNames = `SELECT count(*) > 0, coalesce(max(w.names), '{}'), coalesce(bool_and(w.complete), false)
	FROM infrastructure_devices i LEFT JOIN LATERAL wifi_of($1, i.infrastructure_device_id, '') w ON true WHERE i.org_id = $1 AND i.device_id = $2`

// saidWifi returns what the access points on ports say their Wi-Fi is called, or those whose ports they are.
func (s *Server) saidWifi(ctx context.Context, orgID string, places []socket) (map[socket]apWifi, error) {
	devices, ports := []string{}, []string{}
	for _, p := range places {
		devices, ports = append(devices, p.device), append(ports, p.port)
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT x.device, x.port, s.names, s.complete
		FROM (SELECT DISTINCT * FROM unnest($2::text[], $3::text[]) x (device, port)) x JOIN infrastructure_devices i ON i.org_id = $1 AND i.device_id = x.device
		CROSS JOIN LATERAL (SELECT is_access_point($1, i.infrastructure_device_id) AS itself) t
		LEFT JOIN LATERAL announced_on_port($1, i.infrastructure_device_id, x.port, NULL) a ON true
		JOIN LATERAL wifi_of($1, CASE WHEN t.itself THEN i.infrastructure_device_id WHEN a.how_many = 1 AND a.access_point THEN a.polled END, CASE WHEN t.itself THEN x.port ELSE '' END) s
			ON s.names IS NOT NULL AND (t.itself OR NOT another_access_point($1, i.infrastructure_device_id, x.port, a.polled))`, orgID, devices, ports)
	said := map[socket]apWifi{}
	var at socket
	var ap apWifi
	if _, err := pgx.ForEachRow(rows, []any{&at.device, &at.port, &ap.names, &ap.complete}, func() error {
		said[at] = apWifi{slices.Clone(ap.names), ap.complete}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what access points say their Wi-Fi is called: %w", err)
	}
	return said, nil
}

// maxWifiPlaces is how many the settings show.
const maxWifiPlaces = 5000

// ListWifiNames implements the service.
func (s settingsService) ListWifiNames(ctx context.Context, _ *connect.Request[apiv1.ListWifiNamesRequest]) (*connect.Response[apiv1.ListWifiNamesResponse], error) {
	rows, _ := s.pool.Query(ctx, `
		WITH w AS MATERIALIZED (SELECT x.site_id, x.vlan, x.name, bool_or(x.learned) AS learned FROM (
				SELECT site_id, vlan, name, true AS learned FROM wifi_learned WHERE org_id = $1 UNION ALL SELECT site_id, vlan, name, false FROM wifi_names WHERE org_id = $1) x GROUP BY 1, 2, 3),
		called AS (SELECT DISTINCT ON (i.site_id, v.vlan) i.site_id, v.vlan, v.name FROM infrastructure_devices i
				JOIN infrastructure_vlans v ON v.org_id = $1 AND v.infrastructure_device_id = i.infrastructure_device_id
			WHERE i.org_id = $1 AND v.name <> '' GROUP BY i.site_id, v.vlan, v.name ORDER BY i.site_id, v.vlan, count(*) DESC, v.name COLLATE "C"),
		here AS (SELECT i.site_id, l.vlan, count(DISTINCT m.device_id) AS devices FROM infrastructure_devices i
				JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = i.infrastructure_device_id AND l.current
				JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac AND m.address_space_id IN ('', i.address_space_id)
			WHERE i.org_id = $1 AND (i.site_id, l.vlan) IN (SELECT site_id, vlan FROM w) GROUP BY 1, 2)
		SELECT * FROM (SELECT w.name, w.site_id, s.name AS site, w.vlan, coalesce(c.name, '') AS vlan_name, coalesce(h.devices, 0) AS devices, w.learned, 0 AS points
			FROM w JOIN sites s ON s.org_id = $1 AND s.site_id = w.site_id LEFT JOIN called c ON c.site_id = w.site_id AND c.vlan = w.vlan LEFT JOIN here h ON h.site_id = w.site_id AND h.vlan = w.vlan
			-- An access point with several names doesn't say which one leads where.
			UNION ALL SELECT a.name, i.site_id, s.name, 0, '', 0, true, count(DISTINCT a.infrastructure_device_id) FROM infrastructure_wifi a
				JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = a.infrastructure_device_id JOIN sites s ON s.org_id = $1 AND s.site_id = i.site_id
				WHERE a.org_id = $1 AND NOT EXISTS (SELECT 1 FROM w WHERE w.site_id = i.site_id AND w.name = a.name) GROUP BY 1, 2, 3) x
		ORDER BY lower(name), name COLLATE "C", lower(site), site_id, vlan LIMIT $2`, caller(ctx).orgID, maxWifiPlaces)
	places, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.ListWifiNamesResponse_Place, error) {
		p := &apiv1.ListWifiNamesResponse_Place{Site: &apiv1.Named{}}
		return p, row.Scan(&p.Name, &p.Site.Id, &p.Site.Name, &p.Vlan, &p.VlanName, &p.DevicesNow, &p.Learned, &p.AccessPoints)
	})
	if err != nil {
		return nil, fmt.Errorf("listing which Wi-Fi leads to which VLAN: %w", err)
	}
	return connect.NewResponse(&apiv1.ListWifiNamesResponse{Places: places}), nil
}

// ownWifi fills in which Wi-Fi the device has signed in to last.
func (s *Server) ownWifi(ctx context.Context, orgID string, d *apiv1.Device) error {
	w := &apiv1.Device_OwnWifi{}
	var since, last time.Time
	var id, name string
	// A device that's polled lists its addresses itself. Two address spaces can have the same one, and then it's nobody's.
	err := s.pool.QueryRow(ctx, `
		SELECT w.name, w.since, w.last_at, w.is_now, w.vlan, coalesce(v.name, ''), w.mac::text, w.nas, coalesce(host(w.nas_address), ''), coalesce(d.device_id, ''), coalesce(`+calledName+`, ''),
			coalesce(t.type = 'WAP', false) OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = d.device_id AND is_access_point($1, i.infrastructure_device_id))
		FROM device_wifi($1, $2) w LEFT JOIN infrastructure_vlans v ON v.org_id = $1 AND v.infrastructure_device_id = w.switch AND v.vlan = w.vlan
		LEFT JOIN LATERAL (SELECT min(x.device_id) AS device_id FROM (
				SELECT b.device_id FROM address_spaces p JOIN bindings b ON b.org_id = $1 AND b.address_space_id = p.address_space_id AND b.ip = w.nas_address
					WHERE p.org_id = $1 AND b.closed_at IS NULL AND NOT b.contested
				UNION SELECT i.device_id FROM address_spaces p JOIN infrastructure_addresses a ON a.org_id = $1 AND a.address_space_id = p.address_space_id AND a.ip = w.nas_address
					JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = a.infrastructure_device_id WHERE p.org_id = $1 AND i.device_id IS NOT NULL) x HAVING count(*) = 1) k ON true
		LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = k.device_id
		LEFT JOIN device_types_now t ON t.org_id = $1 AND t.device_id = d.device_id`, orgID, d.GetDeviceId()).
		Scan(&w.Name, &since, &last, &w.Still, &w.Vlan, &w.VlanName, &w.Mac, &w.AskedByName, &w.AskedByAddress, &id, &name, &w.AskedByAccessPoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading which Wi-Fi a device has signed in to: %w", err)
	}
	w.Since, w.LastAt = timestamp(&since), timestamp(&last)
	if id != "" {
		w.AskedBy = &apiv1.Named{Id: id, Name: name}
	}
	d.OwnWifi = w
	return nil
}
