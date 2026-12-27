package api

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// maxVLANNames limits the switch names and Wi-Fi names separately.
const maxVLANNames = 20

// maxVLANNetworks is how many networks of one VLAN are sent.
const maxVLANNetworks = 20

// vlansOf counts the VLANs of an organization ($1) at a site ($2), or at all of them if that's empty. No more than so
// many names ($3) come with each.
//
// A port has a VLAN as ListPorts has it: the member of a LAG has what the LAG does, and the VLAN that untagged frames join
// counts too. One that's on a port both ways counts as untagged, so that no port counts twice.
var vlansOf = `
	WITH mine AS MATERIALIZED (SELECT infrastructure_device_id AS id, site_id FROM infrastructure_devices d WHERE org_id = $1 AND ` + inventory.InService("d") + ` AND site_id = coalesce(nullif($2, ''), site_id)),
	carried AS MATERIALIZED (SELECT p.id, p.name, v.vlan, bool_or(v.plain) AS plain
		FROM (SELECT i.infrastructure_device_id AS id, i.name, ` + pvidOfPort + ` AS pvid, ` + taggedOnPort + ` AS tagged, ` + untaggedOnPort + ` AS untagged
			FROM mine JOIN infrastructure_interfaces i ON i.org_id = $1 AND i.infrastructure_device_id = mine.id AND i.physical` + lagOfPort + `) p
		CROSS JOIN LATERAL (SELECT unnest(p.tagged) AS vlan, false AS plain UNION ALL SELECT unnest(p.untagged), true UNION ALL SELECT p.pvid, true) v
		WHERE v.vlan BETWEEN 1 AND 4094 GROUP BY p.id, p.name, v.vlan),
	known AS MATERIALIZED (SELECT v.infrastructure_device_id AS id, v.vlan, v.name FROM mine JOIN infrastructure_vlans v ON v.org_id = $1 AND v.infrastructure_device_id = mine.id),
	ports AS (SELECT vlan, count(*) FILTER (WHERE plain) AS plain, count(*) FILTER (WHERE NOT plain) AS tagged FROM carried GROUP BY vlan),
	on_switch AS (SELECT vlan, id FROM known UNION SELECT vlan, id FROM carried),
	switches AS (SELECT vlan, count(*) AS n FROM on_switch GROUP BY vlan),
	names AS (SELECT vlan, array_agg(name ORDER BY n DESC, name COLLATE "C") AS list FROM (SELECT vlan, name, count(*) AS n FROM known WHERE name <> '' GROUP BY vlan, name) x GROUP BY vlan),
	seen AS (` + plugged + `coalesce(nullif($2, ''), i.site_id)),
	here AS (SELECT vlan, count(DISTINCT device_id) AS n FROM seen WHERE vlan > 0 GROUP BY vlan),
	-- A site can use the same number for a different network. Only include mappings where this row has evidence.
	wifi AS (SELECT w.vlan, array_agg(DISTINCT w.name COLLATE "C" ORDER BY w.name COLLATE "C") AS list
		FROM wifi_called w WHERE w.org_id = $1 AND (w.site_id, w.vlan) IN (
			SELECT m.site_id, x.vlan FROM (SELECT vlan, id FROM on_switch UNION ALL SELECT vlan, infrastructure_device_id FROM seen) x
			JOIN mine m ON m.id = x.id)
		GROUP BY w.vlan)
	SELECT vlan, coalesce(names.list[:$3::integer], '{}'), greatest(coalesce(cardinality(names.list), 0) - $3::integer, 0), coalesce(ports.plain, 0), coalesce(ports.tagged, 0), coalesce(switches.n, 0), coalesce(here.n, 0),
		coalesce(wifi.list[:$3::integer], '{}'), greatest(coalesce(cardinality(wifi.list), 0) - $3::integer, 0)
	FROM switches FULL JOIN here USING (vlan) LEFT JOIN ports USING (vlan) LEFT JOIN names USING (vlan) LEFT JOIN wifi USING (vlan) ORDER BY vlan`

// ListVlans implements the service.
func (s portService) ListVlans(ctx context.Context, req *connect.Request[apiv1.ListVlansRequest]) (*connect.Response[apiv1.ListVlansResponse], error) {
	orgID, siteID := caller(ctx).orgID, req.Msg.GetSiteId()
	if err := s.siteIs(ctx, orgID, siteID); err != nil {
		return nil, err
	}
	rows, _ := s.pool.Query(ctx, vlansOf, orgID, siteID, maxVLANNames)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Vlan, error) {
		v := &apiv1.Vlan{}
		if err := row.Scan(&v.Id, &v.Names, &v.MoreNames, &v.UntaggedPorts, &v.TaggedPorts, &v.Switches, &v.Devices, &v.WifiNames, &v.MoreWifiNames); err != nil {
			return nil, err
		}
		if v.GetDevices() > 0 {
			v.Query = fmt.Sprintf("vlan:%d", v.GetId())
			if siteID != "" {
				v.Query = with("site", siteID) + " " + v.GetQuery()
			}
		}
		return v, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing the VLANs: %w", err)
	}
	own, err := addressesInVLANs(ctx, s.pool, orgID, siteID, "")
	if err != nil {
		return nil, err
	}
	for _, v := range list {
		all := networksOf(own[v.GetId()], v.GetNames())
		v.Networks = all[:min(len(all), maxVLANNetworks)]
		v.MoreNetworks = uint32(len(all) - len(v.GetNetworks())) //nolint:gosec // it's not negative
	}
	return connect.NewResponse(&apiv1.ListVlansResponse{Vlans: list}), nil
}
