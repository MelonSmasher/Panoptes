package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

const (
	defaultWaitingAfter = 15 * time.Minute
	// maxWaiting is how many waiting addresses a list has.
	maxWaiting = 1000
)

// waitingAddress is one of the view waiting_addresses.
type waitingAddress struct {
	space, spaceName           string
	ip                         netip.Addr
	since, lastAnswered, until time.Time
}

// watchedRange is a range behind routers.
type watchedRange struct {
	*apiv1.WaitingRange
	// read is when the caches of its routers were last read, by their IDs as infrastructure
	// devices. Zero: never. A router has several for its VRFs, and the oldest counts.
	read map[string]time.Time
}

// routersFor returns the routers that would know who has answered in some ranges since a time, and
// haven't been read after that. The view waiting_addresses says the same, but works it out for each
// address again, which takes too long for a whole network.
func routersFor(ranges []*watchedRange, since time.Time) []string {
	var ids []string
	for _, r := range ranges {
		for id, read := range r.read {
			if read.Before(since) && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// watchedRanges finds the ranges that an address is in, however many there are.
type watchedRanges map[string]map[netip.Prefix][]*watchedRange // by address space

func (r watchedRanges) at(space string, ip netip.Addr) (found []*watchedRange) {
	for bits := ip.BitLen(); bits >= 0; bits-- {
		if p, err := ip.Prefix(bits); err == nil {
			found = append(found, r[space][p]...)
		}
	}
	return found
}

// ListWaitingAddresses implements the service.
func (s deviceService) ListWaitingAddresses(ctx context.Context, req *connect.Request[apiv1.ListWaitingAddressesRequest]) (*connect.Response[apiv1.ListWaitingAddressesResponse], error) {
	orgID := caller(ctx).orgID
	var resp *apiv1.ListWaitingAddressesResponse
	// One moment for all of it: an address and the router that it waits for go together.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		resp, err = s.listWaiting(ctx, tx, orgID, req.Msg)
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (s deviceService) listWaiting(ctx context.Context, tx pgx.Tx, orgID string, r *apiv1.ListWaitingAddressesRequest) (*apiv1.ListWaitingAddressesResponse, error) {
	ranges, byID, err := listRoutedRanges(ctx, tx, orgID)
	if err != nil {
		return nil, err
	}
	if id := r.GetRangeId(); id != "" && byID[id] == nil {
		return nil, refuse(connect.CodeNotFound, "there's no such routed range")
	}
	router := ""
	if id := r.GetDeviceId(); id != "" {
		if id, err = resolve(ctx, tx, orgID, id); err != nil {
			return nil, err
		}
		err := tx.QueryRow(ctx, `SELECT infrastructure_device_id FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2`, orgID, id).Scan(&router)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, refuse(connect.CodeFailedPrecondition, "this device isn't a router that's polled")
		}
		if err != nil {
			return nil, fmt.Errorf("looking up a router: %w", err)
		}
	}
	rows, err := tx.Query(ctx, `
		SELECT w.address_space_id, a.name, w.ip, w.since, w.last_answered, w.until FROM waiting_addresses w JOIN address_spaces a USING (org_id, address_space_id)
		WHERE org_id = $1 AND w.since <= $2 ORDER BY w.since, w.ip, w.address_space_id`, orgID, s.now().Add(-s.cfg.WaitingAfter))
	if err != nil {
		return nil, fmt.Errorf("listing the addresses that wait: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (w waitingAddress, err error) {
		err = row.Scan(&w.space, &w.spaceName, &w.ip, &w.since, &w.lastAnswered, &w.until)
		return w, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing the addresses that wait: %w", err)
	}

	resp := &apiv1.ListWaitingAddressesResponse{}
	waitFor := map[string]*apiv1.WaitingRouter{}
	for _, w := range all {
		in := ranges.at(w.space, w.ip)
		routers := routersFor(in, w.since)
		if r.GetRangeId() != "" && !slices.Contains(in, byID[r.GetRangeId()]) || router != "" && !slices.Contains(routers, router) {
			continue
		}
		resp.Total++
		a := &apiv1.WaitingAddress{
			Ip: w.ip.String(), AddressSpace: &apiv1.Named{Id: w.space, Name: w.spaceName}, Since: timestamp(&w.since), LastAnsweredAt: timestamp(&w.lastAnswered), Until: timestamp(&w.until),
		}
		for _, one := range in {
			one.Count++
			a.RangeIds = append(a.RangeIds, one.GetRange().GetId())
		}
		for _, id := range routers {
			if waitFor[id] == nil {
				waitFor[id] = &apiv1.WaitingRouter{InfrastructureDeviceId: id, Router: &apiv1.Named{Name: id}}
			}
			waitFor[id].Count++
			a.Routers = append(a.Routers, waitFor[id].GetRouter()) // its name follows
			for _, one := range in {
				if _, ok := one.read[id]; ok && !slices.Contains(one.Routers, waitFor[id].GetRouter()) {
					one.Routers = append(one.Routers, waitFor[id].GetRouter())
				}
			}
		}
		if len(resp.GetAddresses()) < maxWaiting {
			resp.Addresses = append(resp.Addresses, a)
		}
	}
	for _, one := range byID {
		if one.GetCount() > 0 {
			resp.Ranges = append(resp.Ranges, one.WaitingRange)
		}
	}
	slices.SortFunc(resp.Ranges, func(a, b *apiv1.WaitingRange) int {
		x, y := netip.MustParsePrefix(a.GetRange().GetName()), netip.MustParsePrefix(b.GetRange().GetName()) // from the database
		return cmp.Or(x.Compare(y), cmp.Compare(a.GetRange().GetId(), b.GetRange().GetId()))
	})
	if err := nameRouters(ctx, tx, orgID, waitFor); err != nil {
		return nil, err
	}
	for id, one := range waitFor {
		var oldest *time.Time
		for _, r := range byID {
			if read, ok := r.read[id]; ok && (oldest == nil || read.Before(*oldest)) {
				oldest = &read
			}
		}
		if oldest != nil && !oldest.IsZero() {
			one.LastReadAt = timestamp(oldest)
		}
	}
	byName := func(a, b *apiv1.Named) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.GetName()), strings.ToLower(b.GetName())), cmp.Compare(a.GetId(), b.GetId()))
	}
	for _, one := range waitFor {
		resp.Routers = append(resp.Routers, one)
	}
	slices.SortFunc(resp.Routers, func(a, b *apiv1.WaitingRouter) int { return byName(a.GetRouter(), b.GetRouter()) })
	for _, a := range resp.GetAddresses() {
		slices.SortFunc(a.Routers, byName)
	}
	for _, r := range resp.GetRanges() {
		slices.SortFunc(r.Routers, byName)
	}
	return resp, nil
}

func listRoutedRanges(ctx context.Context, tx pgx.Tx, orgID string) (watchedRanges, map[string]*watchedRange, error) {
	rows, err := tx.Query(ctx, `
		SELECT r.range_id, r.cidr, r.address_space_id, a.name FROM ranges r JOIN address_spaces a USING (org_id, address_space_id)
		WHERE org_id = $1 AND r.kind = 'routed' ORDER BY r.range_id`, orgID)
	if err != nil {
		return nil, nil, fmt.Errorf("listing the routed ranges: %w", err)
	}
	ranges, byID := watchedRanges{}, map[string]*watchedRange{}
	var id, space, spaceName string
	var cidr netip.Prefix
	if _, err := pgx.ForEachRow(rows, []any{&id, &cidr, &space, &spaceName}, func() error {
		one := &watchedRange{&apiv1.WaitingRange{Range: &apiv1.Named{Id: id, Name: cidr.String()}, AddressSpace: &apiv1.Named{Id: space, Name: spaceName}}, map[string]time.Time{}}
		if ranges[space] == nil {
			ranges[space] = map[netip.Prefix][]*watchedRange{}
		}
		byID[id], ranges[space][cidr] = one, append(ranges[space][cidr], one)
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("listing the routed ranges: %w", err)
	}
	if rows, err = tx.Query(ctx, `SELECT range_id, infrastructure_device_id, CASE WHEN bool_and(polled_at IS NOT NULL) THEN min(polled_at) END
		FROM range_routers WHERE org_id = $1 GROUP BY 1, 2`, orgID); err != nil {
		return nil, nil, fmt.Errorf("listing the ranges' routers: %w", err)
	}
	var router string
	var read *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &router, &read}, func() error {
		at := time.Time{}
		if read != nil {
			at = *read
		}
		if byID[id] != nil {
			byID[id].read[router] = at
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("listing the ranges' routers: %w", err)
	}
	return ranges, byID, nil
}

// nameRouters fills in the routers' names, and their IDs as devices.
func nameRouters(ctx context.Context, tx pgx.Tx, orgID string, routers map[string]*apiv1.WaitingRouter) error {
	ids := []string{}
	for id := range routers {
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `
		SELECT infrastructure_device_id, name, coalesce(device_id, '') FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)`, orgID, ids)
	if err != nil {
		return fmt.Errorf("looking up routers: %w", err)
	}
	var id, name, device string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &device}, func() error {
		routers[id].Router.Id, routers[id].Router.Name = device, name
		return nil
	}); err != nil {
		return fmt.Errorf("looking up routers: %w", err)
	}
	return nil
}

// waitingFor is what a lookup says about an address that waits.
type waitingFor struct {
	request int // the position of the address in the request
	waitingLookup
}

// waitingAt returns which of these addresses wait for a router, however short a time.
func (s *Server) waitingAt(ctx context.Context, key lookupKey, spaces []indexer.Ref, ips []netip.Addr) ([]waitingFor, error) {
	spaceIDs, texts := idsOf(spaces), make([]string, len(ips))
	for i, ip := range ips {
		texts[i] = ip.String()
	}
	rows, err := s.pool.Query(ctx, `
		SELECT i.n - 1, k.n - 1, w.since, w.last_answered, w.until,
			(SELECT coalesce(jsonb_agg(jsonb_build_object('id', coalesce(d.device_id, ''), 'name', d.name) ORDER BY lower(d.name), d.infrastructure_device_id), '[]')
				FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY (w.routers) AND d.address_space_id = ANY ($4))
		FROM unnest($3::text[]) WITH ORDINALITY i (ip, n) CROSS JOIN unnest($2::text[]) WITH ORDINALITY k (space, n)
		JOIN waiting_addresses w ON w.org_id = $1 AND w.address_space_id = k.space AND w.ip = i.ip::inet
		ORDER BY i.n, k.n`, key.orgID, spaceIDs, texts, idsOf(key.spaces))
	if err != nil {
		return nil, fmt.Errorf("looking for addresses that wait: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (w waitingFor, err error) {
		var space int
		var routers []byte
		if err := row.Scan(&w.request, &space, &w.Since, &w.LastAnswered, &w.Until, &routers); err != nil {
			return w, err
		}
		w.Space, w.Since, w.LastAnswered, w.Until = spaces[space], w.Since.UTC(), w.LastAnswered.UTC(), w.Until.UTC()
		return w, json.Unmarshal(routers, &w.Routers)
	})
	if err != nil {
		return nil, fmt.Errorf("looking for addresses that wait: %w", err)
	}
	return list, nil
}
