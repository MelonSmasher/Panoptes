package api

import (
	"context"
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
	s.log.InfoContext(ctx, "removed the name of a Wi-Fi", "site", siteID, "vlan", vlan, "by", who.id)
	return connect.NewResponse(&apiv1.RemoveWifiNameResponse{}), nil
}

// vlanAt is a VLAN of a switch, which goes by its ID as a device.
type vlanAt struct {
	device string
	vlan   uint32
}

// wifiNames returns what people call the Wi-Fi of the VLANs of these switches, by the sites that the switches are at.
func (s *Server) wifiNames(ctx context.Context, orgID string, switches ...string) (map[vlanAt][]string, error) {
	if len(switches) == 0 {
		return nil, nil
	}
	rows, _ := s.pool.Query(ctx, `SELECT i.device_id, w.vlan, w.name FROM infrastructure_devices i JOIN wifi_names w ON w.org_id = $1 AND w.site_id = i.site_id
		WHERE i.org_id = $1 AND i.device_id = ANY ($2) ORDER BY w.name COLLATE "C"`, orgID, switches)
	names := map[vlanAt][]string{}
	var at vlanAt
	var name string
	if _, err := pgx.ForEachRow(rows, []any{&at.device, &at.vlan, &name}, func() error { names[at] = append(names[at], name); return nil }); err != nil {
		return nil, fmt.Errorf("reading the names of Wi-Fi: %w", err)
	}
	return names, nil
}
