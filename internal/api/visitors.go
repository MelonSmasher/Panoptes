package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	maxVisitorNetworks = 200
	maxVisitorVLANs    = 64
	// maxResidents is how many devices there are to ask about, and to mark as known, at once.
	maxResidents = 100
	// residentFor is how long a device has to have been there to be asked about. Few guests stay for a month.
	residentFor = 30 * 24 * time.Hour
	// thisWeek is how far back the visitors of a week go. Bindings are kept for longer.
	thisWeek = 7 * 24 * time.Hour
	// widestVisitors4 and widestVisitors6 are the largest networks that can be marked. One that has half of the internet
	// in it is a mistake.
	widestVisitors4, widestVisitors6 = 8, 32
)

var errNoVisitorNetwork = refuse(connect.CodeNotFound, "there's no such network for visitors")

// OFFSET 0 keeps the VLAN lookup tied to the visitor. Otherwise Postgres
// builds a hash of every matching move in location history for each network.
const visitorNetworksSQL = `
		SELECT v.visitor_network_id, a.address_space_id, a.name, v.cidr, v.vlans, v.scan, v.ask_names, v.marked_at, v.reviewed_at IS NOT NULL,
			coalesce(eyes.list, '[]'), coalesce(n.now, 0), coalesce(n.week, 0), (
				SELECT count(*) FROM devices d WHERE d.org_id = v.org_id AND d.visitor_since IS NOT NULL AND d.first_seen >= v.marked_at AND d.status <> 'merged' AND is_visitor(d.org_id, d.device_id)
					AND (EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.address_space_id = v.address_space_id AND (b.ip <<= v.cidr OR b.visitor_network_id = v.visitor_network_id))
						OR EXISTS (SELECT 1 FROM device_macs m JOIN (SELECT org_id, mac, vlan, infrastructure_device_id FROM locations UNION ALL SELECT org_id, mac, vlan, infrastructure_device_id FROM location_history) l
								ON l.org_id = m.org_id AND l.mac = m.mac JOIN infrastructure_devices i ON i.org_id = l.org_id AND i.infrastructure_device_id = l.infrastructure_device_id
							WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND i.address_space_id = v.address_space_id AND l.vlan = ANY (v.vlans) OFFSET 0)))
		FROM visitor_networks v JOIN address_spaces a USING (org_id, address_space_id)
		LEFT JOIN LATERAL (SELECT jsonb_agg(DISTINCT jsonb_build_object('id', e.eye_id, 'name', e.name)) AS list FROM ranges r JOIN eyes e USING (org_id, eye_id)
			WHERE r.org_id = v.org_id AND r.address_space_id = v.address_space_id AND r.cidr && v.cidr) eyes ON true
		LEFT JOIN LATERAL (
			SELECT count(DISTINCT b.device_id) FILTER (WHERE b.closed_at IS NULL) AS now, count(DISTINCT b.device_id) AS week
			FROM bindings b JOIN devices d ON d.org_id = b.org_id AND d.device_id = b.device_id
			WHERE b.org_id = v.org_id AND b.address_space_id = v.address_space_id AND (b.ip <<= v.cidr OR b.visitor_network_id = v.visitor_network_id)
				AND (b.closed_at IS NULL OR b.last_observed > $3) AND d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id)) n ON true
		WHERE v.org_id = $1 AND $2 IN ('', v.visitor_network_id) AND v.removed_at IS NULL ORDER BY lower(a.name), a.address_space_id, v.cidr`

// visitorNetworks returns those of an organization, or the one with an ID.
func (s *Server) visitorNetworks(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.VisitorNetwork, error) {
	rows, _ := q.Query(ctx, visitorNetworksSQL, orgID, id, s.now().Add(-thisWeek))
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.VisitorNetwork, error) {
		n := &apiv1.VisitorNetwork{AddressSpace: &apiv1.Named{}}
		var cidr netip.Prefix
		var marked time.Time
		var eyes []struct{ ID, Name string }
		err := row.Scan(&n.VisitorNetworkId, &n.AddressSpace.Id, &n.AddressSpace.Name, &cidr, &n.Vlans, &n.Scan, &n.AskNames, &marked, &n.Reviewed, &eyes, &n.Now, &n.ThisWeek, &n.CameSince)
		n.Cidr, n.MarkedAt = cidr.String(), timestamp(&marked)
		n.Revision = revisionOf(n.GetVlans(), n.GetScan(), n.GetAskNames())
		for _, e := range eyes {
			n.Eyes = append(n.Eyes, &apiv1.Named{Id: e.ID, Name: e.Name})
		}
		sortNamed(n.GetEyes())
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing the networks for visitors: %w", err)
	}
	return list, nil
}

func sortNamed(list []*apiv1.Named) {
	slices.SortFunc(list, func(a, b *apiv1.Named) int {
		return slices.Compare([]string{a.GetName(), a.GetId()}, []string{b.GetName(), b.GetId()})
	})
}

// ListVisitorNetworks implements the service.
func (s settingsService) ListVisitorNetworks(ctx context.Context, _ *connect.Request[apiv1.ListVisitorNetworksRequest]) (*connect.Response[apiv1.ListVisitorNetworksResponse], error) {
	list, err := s.visitorNetworks(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListVisitorNetworksResponse{Networks: list, CanMark: true}), nil
}

// swallowed is a network for visitors that becomes a part of a larger one.
type swallowed struct {
	ID    string       `json:"id"`
	CIDR  netip.Prefix `json:"cidr"`
	VLANs []uint32     `json:"vlans"`
}

// markable checks that a network can be marked. It returns the eyes that have a range in it, and the smaller ones in it that
// are marked already.
func markable(ctx context.Context, q db.Querier, orgID, space, typed string) (netip.Prefix, []*apiv1.Named, []swallowed, error) {
	cidr, err := parseNetwork(typed, false)
	if err != nil {
		return cidr, nil, nil, err
	}
	widest := widestVisitors4
	if cidr.Addr().Is6() {
		widest = widestVisitors6
	}
	if cidr.Bits() < widest {
		return cidr, nil, nil, refuse(connect.CodeInvalidArgument, "%s is too large; it can be a /%d at most", cidr, widest)
	}
	var known bool
	var others []swallowed
	var marked int
	var eyes []struct{ ID, Name string }
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM address_spaces WHERE org_id = $1 AND address_space_id = $2),
			coalesce((SELECT jsonb_agg(jsonb_build_object('id', visitor_network_id, 'cidr', cidr, 'vlans', vlans) ORDER BY cidr) FROM visitor_networks
				WHERE org_id = $1 AND address_space_id = $2 AND cidr && $3 AND removed_at IS NULL), '[]'),
			(SELECT count(*) FROM visitor_networks WHERE org_id = $1 AND removed_at IS NULL),
			coalesce((SELECT jsonb_agg(DISTINCT jsonb_build_object('id', e.eye_id, 'name', e.name)) FROM ranges r JOIN eyes e USING (org_id, eye_id)
				WHERE r.org_id = $1 AND r.address_space_id = $2 AND r.cidr && $3), '[]')`, orgID, space, cidr).Scan(&known, &others, &marked, &eyes); err != nil {
		return cidr, nil, nil, fmt.Errorf("checking a network for visitors: %w", err)
	}
	switch {
	case !known:
		return cidr, nil, nil, refuse(connect.CodeInvalidArgument, "there's no such address space")
	case len(others) > 0 && others[0].CIDR == cidr:
		return cidr, nil, nil, refuse(connect.CodeAlreadyExists, "%s is marked already", cidr)
	case len(others) > 0 && others[0].CIDR.Bits() < cidr.Bits():
		return cidr, nil, nil, refuse(connect.CodeAlreadyExists, "%s is a part of %s, which is marked already", cidr, others[0].CIDR)
	case len(eyes) == 0:
		return cidr, nil, nil, refuse(connect.CodeInvalidArgument, "none of your ranges is in %s", cidr)
	case marked-len(others) >= maxVisitorNetworks:
		return cidr, nil, nil, refuse(connect.CodeFailedPrecondition, "there are %d of them already; remove some first", marked)
	}
	var list []*apiv1.Named
	for _, e := range eyes {
		list = append(list, &apiv1.Named{Id: e.ID, Name: e.Name})
	}
	sortNamed(list)
	return cidr, list, others, nil
}

// checkVLANs puts them in order.
func checkVLANs(list []uint32) ([]int32, error) {
	out := []int32{} // not NULL
	for _, v := range list {
		if v < 1 || v > 4094 {
			return nil, refuse(connect.CodeInvalidArgument, "a VLAN has a number from 1 to 4094")
		}
		out = append(out, int32(v)) //nolint:gosec // it's at most 4094
	}
	slices.Sort(out)
	if out = slices.Compact(out); len(out) > maxVisitorVLANs {
		return nil, refuse(connect.CodeInvalidArgument, "a network can have up to %d VLANs", maxVisitorVLANs)
	}
	return out, nil
}

// CheckVisitorNetwork implements the service.
func (s settingsService) CheckVisitorNetwork(ctx context.Context, req *connect.Request[apiv1.CheckVisitorNetworkRequest]) (*connect.Response[apiv1.CheckVisitorNetworkResponse], error) {
	who, space := caller(ctx), req.Msg.GetAddressSpaceId()
	cidr, eyes, _, err := markable(ctx, s.pool, who.orgID, space, req.Msg.GetCidr())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CheckVisitorNetworkResponse{Eyes: eyes}
	// The same as what ingest goes by when it has been marked, as far as addresses go.
	if err := s.pool.QueryRow(ctx, `
		WITH there AS (
			SELECT d.device_id, NOT EXISTS (SELECT 1 FROM (SELECT o.address_space_id, o.ip FROM bindings o WHERE o.org_id = $1 AND o.device_id = d.device_id
					UNION ALL SELECT h.address_space_id, h.ip FROM binding_history h WHERE h.org_id = $1 AND h.device_id = d.device_id) x
				WHERE NOT (x.address_space_id = $2 AND x.ip <<= $3) AND visitor_network($1, x.address_space_id, x.ip) IS NULL
					AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = x.address_space_id AND r.cidr >>= x.ip)) AS only_there
			FROM devices d WHERE d.org_id = $1 AND d.status IN ('active', 'stale') AND d.joined_at IS NULL AND NOT is_kept($1, d.device_id)
				AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = d.device_id AND b.address_space_id = $2 AND b.ip <<= $3))
		SELECT count(*) FILTER (WHERE only_there), count(*) FILTER (WHERE NOT only_there) FROM there`, who.orgID, space, cidr).Scan(&resp.Visitors, &resp.Ordinary); err != nil {
		return nil, fmt.Errorf("counting who would be a visitor: %w", err)
	}
	// A VLAN is one of theirs if nearly everybody in it whose address is known has it in that network.
	if err := s.pool.QueryRow(ctx, `
		SELECT coalesce(array_agg(vlan ORDER BY vlan), '{}') FROM (
			SELECT l.vlan FROM locations l JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
				JOIN bindings b ON b.org_id = l.org_id AND b.address_space_id = i.address_space_id AND b.mac = l.mac AND b.closed_at IS NULL AND family(b.ip) = family($3::cidr)
			WHERE l.org_id = $1 AND i.address_space_id = $2 AND l.vlan > 0 AND l.current GROUP BY l.vlan
			HAVING count(*) FILTER (WHERE b.ip <<= $3) >= 0.9 * count(*) LIMIT $4) v`, who.orgID, space, cidr, maxVisitorVLANs).Scan(&resp.Vlans); err != nil {
		return nil, fmt.Errorf("looking for the VLANs of a network: %w", err)
	}
	first, last := ends(cidr)
	rows, _ := s.pool.Query(ctx, `
		SELECT device_id, ip, first_seen, vendor, type, gateway FROM (
			SELECT DISTINCT ON (d.device_id) d.device_id, b.ip, d.first_seen, coalesce(t.type, '') AS type,
				coalesce((SELECT m.vendor FROM device_macs m WHERE m.org_id = $1 AND m.device_id = d.device_id AND m.vendor <> '' ORDER BY m.mac LIMIT 1), '') AS vendor,
				b.ip IN ($4, $5) OR EXISTS (SELECT 1 FROM dhcp_servers s JOIN ranges r ON r.org_id = s.org_id AND r.eye_id = s.eye_id AND r.interface = s.interface
					WHERE s.org_id = $1 AND r.address_space_id = $2 AND r.cidr && $3 AND s.server = host(b.ip)) AS gateway
			FROM devices d JOIN bindings b ON b.org_id = d.org_id AND b.device_id = d.device_id LEFT JOIN device_types_now t ON t.org_id = d.org_id AND t.device_id = d.device_id
			WHERE d.org_id = $1 AND d.status IN ('active', 'stale') AND b.address_space_id = $2 AND b.ip <<= $3 AND (b.closed_at IS NULL OR b.last_observed > $6) AND NOT is_kept($1, d.device_id)
			ORDER BY d.device_id, b.ip) x
		WHERE gateway OR first_seen < $6 ORDER BY gateway DESC, first_seen, device_id LIMIT $7`, who.orgID, space, cidr, first, last, s.now().Add(-residentFor), maxResidents)
	names := newTimeline()
	resp.Residents, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.CheckVisitorNetworkResponse_Resident, error) {
		r := &apiv1.CheckVisitorNetworkResponse_Resident{}
		var id string
		var ip netip.Addr
		var seen time.Time
		err := row.Scan(&id, &ip, &seen, &r.Vendor, &r.Type, &r.PerhapsGateway)
		r.Device, r.Ip, r.FirstSeenAt = refTo(names.names, id), ip.Unmap().String(), timestamp(&seen)
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking for who's at home in a network: %w", err)
	}
	if err := names.fill(ctx, s.pool, who.orgID); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// ends are the first and the last address that a host in a network can have. Routers mostly have one of those.
func ends(p netip.Prefix) (first, last netip.Addr) {
	raw := p.Addr().AsSlice()
	for i := range raw {
		if bits := p.Bits() - 8*i; bits < 8 {
			raw[i] |= byte(0xff >> max(bits, 0))
		}
	}
	last, _ = netip.AddrFromSlice(raw)
	if first = p.Addr(); p.Bits() < p.Addr().BitLen()-1 {
		first = first.Next()
		if last.Is4() { // that one is for everybody
			last = last.Prev()
		}
	}
	return first, last
}

func visitorFacts(n *apiv1.VisitorNetwork) facts {
	vlans := listOf{}
	for _, v := range n.GetVlans() {
		vlans = append(vlans, strconv.FormatUint(uint64(v), 10))
	}
	return facts{"address_space": n.GetAddressSpace().GetName(), "vlans": vlans, "scan": yesOrNo(n.GetScan()), "ask_names": yesOrNo(n.GetAskNames())}
}

// MarkVisitorNetwork implements the service.
func (s settingsService) MarkVisitorNetwork(ctx context.Context, req *connect.Request[apiv1.MarkVisitorNetworkRequest]) (*connect.Response[apiv1.MarkVisitorNetworkResponse], error) {
	who, r := caller(ctx), req.Msg
	vlans, err := checkVLANs(r.GetVlans())
	if err != nil {
		return nil, err
	}
	known := slices.Compact(slices.Sorted(slices.Values(r.GetKnownDeviceIds())))
	if len(known) > maxResidents {
		return nil, refuse(connect.CodeInvalidArgument, "up to %d devices can be marked as known at once", maxResidents)
	}
	resp := &apiv1.MarkVisitorNetworkResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		cidr, eyes, inside, err := markable(ctx, tx, who.orgID, r.GetAddressSpaceId(), r.GetCidr())
		if err != nil {
			return err
		}
		// Those in it become a part of it, with their VLANs, so that whoever is a visitor by one of those stays one. All else is as
		// somebody has just said. The new one has a date of its own: who was first seen before that in the rest of it has a history
		// that nobody has agreed to lose.
		all := slices.Clone(r.GetVlans())
		for _, one := range inside {
			all = append(all, one.VLANs...)
			gone, err := s.visitorNetwork(ctx, tx, who.orgID, one.ID)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE visitor_networks SET removed_at = $3 WHERE org_id = $1 AND visitor_network_id = $2`, who.orgID, one.ID, s.now()); err != nil {
				return fmt.Errorf("making a network for visitors a part of another one: %w", err)
			}
			if err := s.record(ctx, tx, logged{"visitor_network.unmarked", one.ID, gone.GetCidr(), compare(visitorFacts(gone), nil)}); err != nil {
				return err
			}
		}
		if vlans, err = checkVLANs(all); err != nil {
			return err
		}
		yes := true
		for _, id := range known { // in the order that ingest locks them in
			if err := s.edit(ctx, tx, who, id, edit{known: &yes}); errors.Is(err, pgx.ErrNoRows) {
				return errNoDeviceThere
			} else if err != nil {
				return err
			}
		}
		id := db.NewID()
		_, err = tx.Exec(ctx, `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, scan, ask_names, marked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			who.orgID, id, r.GetAddressSpaceId(), cidr, vlans, r.GetScan(), r.GetAskNames(), s.now())
		if isDuplicate(err) {
			return refuse(connect.CodeAlreadyExists, "%s is marked already", cidr)
		}
		if err != nil {
			return fmt.Errorf("marking a network for visitors: %w", err)
		}
		if err := s.tellEyes(ctx, tx, who.orgID, namedIDs(eyes)...); err != nil {
			return err
		}
		if resp.Network, err = s.visitorNetwork(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"visitor_network.marked", id, cidr.String(), compare(nil, visitorFacts(resp.GetNetwork()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "marked a network as being for visitors", "network", resp.GetNetwork().GetCidr(), "address_space", r.GetAddressSpaceId(), "known", len(known), "by", who.id)
	return connect.NewResponse(resp), nil
}

func namedIDs(list []*apiv1.Named) (ids []string) {
	for _, n := range list {
		ids = append(ids, n.GetId())
	}
	return ids
}

func (s *Server) visitorNetwork(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.VisitorNetwork, error) {
	if id == "" {
		return nil, errNoVisitorNetwork
	}
	list, err := s.visitorNetworks(ctx, q, orgID, id)
	if err == nil && len(list) == 0 {
		err = errNoVisitorNetwork
	}
	if err != nil {
		return nil, err
	}
	return list[0], nil
}

// UpdateVisitorNetwork implements the service.
func (s settingsService) UpdateVisitorNetwork(ctx context.Context, req *connect.Request[apiv1.UpdateVisitorNetworkRequest]) (*connect.Response[apiv1.UpdateVisitorNetworkResponse], error) {
	who, r := caller(ctx), req.Msg
	vlans, err := checkVLANs(r.GetVlans())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateVisitorNetworkResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		before, err := s.visitorNetwork(ctx, tx, who.orgID, r.GetVisitorNetworkId())
		if err != nil {
			return err
		}
		if err := unchanged(r.GetRevision(), before.GetRevision()); err != nil {
			return err
		}
		// Those who are there are gone through again: with other VLANs, somebody else can be one.
		if _, err := tx.Exec(ctx, `UPDATE visitor_networks SET vlans = $3, scan = $4, ask_names = $5, reviewed_at = CASE WHEN vlans = $3 THEN reviewed_at END
			WHERE org_id = $1 AND visitor_network_id = $2`, who.orgID, r.GetVisitorNetworkId(), vlans, r.GetScan(), r.GetAskNames()); err != nil {
			return fmt.Errorf("changing a network for visitors: %w", err)
		}
		if err := s.tellEyes(ctx, tx, who.orgID, namedIDs(before.GetEyes())...); err != nil {
			return err
		}
		if resp.Network, err = s.visitorNetwork(ctx, tx, who.orgID, r.GetVisitorNetworkId()); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "visitor_network.changed", before.GetVisitorNetworkId(), before.GetCidr(), visitorFacts(before), visitorFacts(resp.GetNetwork()))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a network for visitors", "network", resp.GetNetwork().GetCidr(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// UnmarkVisitorNetwork implements the service. Ingest makes ordinary devices of its visitors, and deletes the row then.
func (s settingsService) UnmarkVisitorNetwork(ctx context.Context, req *connect.Request[apiv1.UnmarkVisitorNetworkRequest]) (*connect.Response[apiv1.UnmarkVisitorNetworkResponse], error) {
	who, id := caller(ctx), req.Msg.GetVisitorNetworkId()
	var gone *apiv1.VisitorNetwork
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) (err error) {
		if gone, err = s.visitorNetwork(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE visitor_networks SET removed_at = $3 WHERE org_id = $1 AND visitor_network_id = $2`, who.orgID, id, s.now()); err != nil {
			return fmt.Errorf("taking the mark off a network for visitors: %w", err)
		}
		if err := s.tellEyes(ctx, tx, who.orgID, namedIDs(gone.GetEyes())...); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"visitor_network.unmarked", id, gone.GetCidr(), compare(visitorFacts(gone), nil)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "took the mark off a network for visitors", "network", gone.GetCidr(), "by", who.id)
	return connect.NewResponse(&apiv1.UnmarkVisitorNetworkResponse{}), nil
}
