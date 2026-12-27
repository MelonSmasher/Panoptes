package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
)

const (
	// dhcpNetworksMost is how many networks one answer has.
	dhcpNetworksMost = 1000
	dhcpDaysMost     = uint32(leases.ScopeDaysKept / (24 * time.Hour))
)

// ListDhcpNetworks implements the service.
func (s dhcpLeaseService) ListDhcpNetworks(ctx context.Context, req *connect.Request[apiv1.ListDhcpNetworksRequest]) (*connect.Response[apiv1.ListDhcpNetworksResponse], error) {
	org := caller(ctx).orgID
	rows, _ := s.pool.Query(ctx, `
		SELECT count(*) OVER (), n.address_space_id, a.name, n.network::text, host(n.first_ip), host(n.last_ip), n.in_use, n.free, n.reserved, n.read_at, f.since, coalesce(r.range_id, ''),
			ARRAY(SELECT server_id FROM lease_servers s WHERE s.org_id = $1 AND s.server_id = ANY (n.servers) ORDER BY lower(s.name), s.server_id),
			ARRAY(SELECT name FROM lease_servers s WHERE s.org_id = $1 AND s.server_id = ANY (n.servers) ORDER BY lower(s.name), s.server_id),
			d.days, d.in_use, d.free
		FROM dhcp_networks n JOIN address_spaces a USING (org_id, address_space_id)
		LEFT JOIN dhcp_scopes_full f USING (org_id, address_space_id, network)
		LEFT JOIN LATERAL (SELECT range_id FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = n.address_space_id AND r.cidr && n.network
			ORDER BY r.cidr = n.network DESC, masklen(r.cidr) DESC, r.range_id LIMIT 1) r ON true
		CROSS JOIN LATERAL (SELECT coalesce(array_agg(to_char(day, 'YYYY-MM-DD') ORDER BY day), '{}') AS days, coalesce(array_agg(in_use ORDER BY day), '{}') AS in_use, coalesce(array_agg(free ORDER BY day), '{}') AS free
			FROM dhcp_scope_days d WHERE d.org_id = $1 AND d.address_space_id = n.address_space_id AND d.network = n.network AND d.day > ($3::timestamptz AT TIME ZONE 'UTC')::date - $4::int) d
		WHERE n.org_id = $1 AND ($2 = '' OR EXISTS (SELECT 1 FROM ranges x WHERE x.org_id = $1 AND x.range_id = $2 AND x.address_space_id = n.address_space_id AND x.cidr && n.network))
		ORDER BY n.in_use::float8 / greatest(n.in_use + n.free, 1) DESC, n.network, n.address_space_id LIMIT $5`,
		org, req.Msg.GetRangeId(), s.now(), min(req.Msg.GetDays(), dhcpDaysMost), dhcpNetworksMost)
	resp := &apiv1.ListDhcpNetworksResponse{}
	var err error
	resp.Networks, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.DhcpNetwork, error) {
		v := &apiv1.DhcpNetwork{AddressSpace: &apiv1.Named{}}
		var read, full *time.Time
		var ids, names, days []string
		var inUse, free []uint32
		if err := row.Scan(&resp.Total, &v.AddressSpace.Id, &v.AddressSpace.Name, &v.Network, &v.First, &v.Last, &v.InUse, &v.Free, &v.Reserved, &read, &full, &v.RangeId, &ids, &names, &days, &inUse, &free); err != nil {
			return nil, err
		}
		v.ReadAt, v.FullSince = timestamp(read), timestamp(full)
		for i, id := range ids {
			v.Servers = append(v.Servers, &apiv1.Named{Id: id, Name: names[i]})
		}
		for i, day := range days {
			v.Days = append(v.Days, &apiv1.DhcpNetwork_Day{Day: day, InUse: inUse[i], Free: free[i]})
		}
		return v, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing how full networks are: %w", err)
	}
	if resp.Given, err = s.givenIn(ctx, org, req.Msg.GetRangeId()); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// givenIn returns what DHCP gives to the devices of a range.
func (s dhcpLeaseService) givenIn(ctx context.Context, org, rangeID string) ([]*apiv1.DhcpGiven, error) {
	if rangeID == "" {
		return nil, nil
	}
	var space string
	var within netip.Prefix
	err := s.pool.QueryRow(ctx, `SELECT address_space_id, cidr FROM ranges WHERE org_id = $1 AND range_id = $2`, org, rangeID).Scan(&space, &within)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("looking for a range: %w", err)
	}
	list, err := leases.ReadGiven(ctx, s.pool, org, space, within, s.now())
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	for _, g := range list {
		ips = slices.Concat(ips, g.DNS, g.Gateways)
	}
	who, err := leases.Holders(ctx, s.pool, org, space, ips)
	if err != nil {
		return nil, err
	}
	addresses := func(ips []netip.Addr) []*apiv1.DhcpGiven_Address {
		out := make([]*apiv1.DhcpGiven_Address, len(ips))
		for i, ip := range ips {
			out[i] = &apiv1.DhcpGiven_Address{Ip: ip.String(), DeviceId: who[ip]}
		}
		return out
	}
	out := make([]*apiv1.DhcpGiven, len(list))
	for i, g := range list {
		out[i] = &apiv1.DhcpGiven{Network: g.Network.String(), Dns: addresses(g.DNS), Gateways: addresses(g.Gateways), SomeDiffer: g.SomeDiffer, SaidAt: timestamppb.New(g.At)}
		for _, server := range g.Servers {
			out[i].Servers = append(out[i].Servers, &apiv1.Named{Id: server.ID, Name: server.Name})
		}
		for _, ip := range g.From {
			out[i].HeardFrom = append(out[i].HeardFrom, ip.String())
		}
	}
	return out, nil
}
