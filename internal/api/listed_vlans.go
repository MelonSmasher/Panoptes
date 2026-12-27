package api

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// maxVLANNames is how many names of one VLAN are sent. Most have one or two.
const maxVLANNames = 20

// maxVLANNetworks is how many networks of one VLAN are sent.
const maxVLANNetworks = 20

// vlansOf counts the VLANs of an organization ($1) at a site ($2), or at all of them if that's empty. No more than so
// many names ($3) come with each.
//
// A port has a VLAN as ListPorts has it: the member of a LAG has what the LAG does, and the VLAN that untagged frames join
// counts too. One that's on a port both ways counts as untagged, so that no port counts twice.
var vlansOf = `
	WITH mine AS MATERIALIZED (SELECT infrastructure_device_id AS id FROM infrastructure_devices d WHERE org_id = $1 AND ` + inventory.InService("d") + ` AND site_id = coalesce(nullif($2, ''), site_id)),
	carried AS MATERIALIZED (SELECT p.id, p.name, v.vlan, bool_or(v.plain) AS plain
		FROM (SELECT i.infrastructure_device_id AS id, i.name, ` + pvidOfPort + ` AS pvid, ` + taggedOnPort + ` AS tagged, ` + untaggedOnPort + ` AS untagged
			FROM mine JOIN infrastructure_interfaces i ON i.org_id = $1 AND i.infrastructure_device_id = mine.id AND i.physical` + lagOfPort + `) p
		CROSS JOIN LATERAL (SELECT unnest(p.tagged) AS vlan, false AS plain UNION ALL SELECT unnest(p.untagged), true UNION ALL SELECT p.pvid, true) v
		WHERE v.vlan BETWEEN 1 AND 4094 GROUP BY p.id, p.name, v.vlan),
	known AS MATERIALIZED (SELECT v.infrastructure_device_id AS id, v.vlan, v.name FROM mine JOIN infrastructure_vlans v ON v.org_id = $1 AND v.infrastructure_device_id = mine.id),
	ports AS (SELECT vlan, count(*) FILTER (WHERE plain) AS plain, count(*) FILTER (WHERE NOT plain) AS tagged FROM carried GROUP BY vlan),
	switches AS (SELECT vlan, count(*) AS n FROM (SELECT vlan, id FROM known UNION SELECT vlan, id FROM carried) x GROUP BY vlan),
	names AS (SELECT vlan, array_agg(name ORDER BY n DESC, name COLLATE "C") AS list FROM (SELECT vlan, name, count(*) AS n FROM known WHERE name <> '' GROUP BY vlan, name) x GROUP BY vlan),
	here AS (SELECT vlan, count(DISTINCT device_id) AS n FROM (` + plugged + `coalesce(nullif($2, ''), i.site_id)) x WHERE vlan > 0 GROUP BY vlan)
	SELECT vlan, coalesce(names.list[:$3::integer], '{}'), greatest(coalesce(cardinality(names.list), 0) - $3::integer, 0), coalesce(ports.plain, 0), coalesce(ports.tagged, 0), coalesce(switches.n, 0), coalesce(here.n, 0)
	FROM switches FULL JOIN here USING (vlan) LEFT JOIN ports USING (vlan) LEFT JOIN names USING (vlan) ORDER BY vlan`

// ListVlans implements the service.
func (s portService) ListVlans(ctx context.Context, req *connect.Request[apiv1.ListVlansRequest]) (*connect.Response[apiv1.ListVlansResponse], error) {
	orgID, siteID := caller(ctx).orgID, req.Msg.GetSiteId()
	if err := s.siteIs(ctx, orgID, siteID); err != nil {
		return nil, err
	}
	rows, _ := s.pool.Query(ctx, vlansOf, orgID, siteID, maxVLANNames)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Vlan, error) {
		v := &apiv1.Vlan{}
		if err := row.Scan(&v.Id, &v.Names, &v.MoreNames, &v.UntaggedPorts, &v.TaggedPorts, &v.Switches, &v.Devices); err != nil {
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
