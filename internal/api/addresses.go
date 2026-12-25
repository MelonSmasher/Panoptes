package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// holdersPage is how many holders of an address come at once.
const holdersPage = 100

type addressService struct{ *Server }

// everHeld are all that have or had an address: that of i, in the address space of k. Those of long ago are
// in another table.
//
// A binding ends when it's clear that it's over, and that takes some time. last_held is the last time that
// its device was seen with it.
const everHeld = `
	SELECT b.device_id, b.mac, b.opened_at, b.closed_at, b.contested, b.close_reason, b.binding_id, b.generation, least(b.last_held, b.closed_at) AS last_held,
		array_append(b.earlier_macs, b.mac) AS macs, b.source_interval FROM bindings b
		WHERE b.org_id = $1 AND b.address_space_id = k.space AND b.ip = i.ip::inet AND b.device_id IS NOT NULL AND (b.closed_at IS NULL OR b.close_reason NOT IN ` + neverHeld + `)
	UNION ALL
	SELECT b.device_id, b.mac, b.opened_at, b.closed_at, false, b.close_reason, b.binding_id, 0, least(b.last_observed, b.closed_at),
		array_append(b.earlier_macs, b.mac), interval '0' FROM binding_history b
		WHERE b.org_id = $1 AND b.address_space_id = k.space AND b.ip = i.ip::inet AND b.device_id IS NOT NULL AND b.close_reason NOT IN ` + neverHeld

// claimed are all that used an address of somebody else's around the time $4, as everHeld are its holders. A claim
// lasts from the first to the last time that they were seen there. Two that were one for a while, and used the same address,
// are both among them for that time: nobody can say which of them it was.
const claimed = `
	SELECT b.device_id, b.mac, b.opened_at, b.closed_at, b.binding_id FROM bindings b
		WHERE b.org_id = $1 AND b.address_space_id = k.space AND b.ip = i.ip::inet AND b.device_id IS NOT NULL AND b.close_reason = 'contested'
			AND b.opened_at <= $4::timestamptz + interval '15 minutes' AND b.closed_at >= $4::timestamptz - interval '15 minutes'
	UNION ALL
	SELECT b.device_id, b.mac, b.opened_at, b.closed_at, b.binding_id FROM binding_history b
		WHERE b.org_id = $1 AND b.address_space_id = k.space AND b.ip = i.ip::inet AND b.device_id IS NOT NULL AND b.close_reason = 'contested'
			AND b.opened_at <= $4::timestamptz + interval '15 minutes' AND b.closed_at >= $4::timestamptz - interval '15 minutes'
	UNION ALL
	SELECT u.id, NULL, x."from", x."to", d.decision_id FROM device_decisions d CROSS JOIN LATERAL jsonb_to_recordset(d.shared) x (space text, ip inet, "from" timestamptz, "to" timestamptz)
		CROSS JOIN LATERAL (VALUES (d.device_id), (d.other_device_id)) u (id)
		WHERE d.org_id = $1 AND d.shared IS NOT NULL AND x.space = k.space AND x.ip = i.ip::inet
			AND x."from" <= $4::timestamptz + interval '15 minutes' AND x."to" >= $4::timestamptz - interval '15 minutes'`

// unwatchedThen says whether no eye was looking at the address i.ip of k.space at the time $4, since when and until when.
// Those that should have been are the ones with a range that it's in. If there never was one, it's not known to be
// unwatched: a router can tell of it.
//
// Eyes miss something now and then. It takes notLooking to count.
const unwatchedThen = `
	SELECT x.unwatched, CASE WHEN x.unwatched AND x.since > '-infinity' THEN x.since END AS since, CASE WHEN x.unwatched AND x.until < 'infinity' THEN x.until END AS until, x.eyes
	FROM (
		SELECT CASE WHEN count(*) FILTER (WHERE p.there) > 0 THEN bool_and(m.since IS NOT NULL) FILTER (WHERE p.there) ELSE count(*) > 0 END AS unwatched,
			CASE WHEN count(*) FILTER (WHERE p.there) > 0 THEN max(m.since) FILTER (WHERE p.there) ELSE max(p.posted_until) FILTER (WHERE p.posted_until <= $4) END AS since,
			CASE WHEN count(*) FILTER (WHERE p.there) > 0 THEN min(m.until) FILTER (WHERE p.there) ELSE min(p.posted_from) FILTER (WHERE p.posted_from > $4) END AS until,
			coalesce(array_agg(DISTINCT p.eye_id) FILTER (WHERE p.there), '{}') AS eyes
		FROM (SELECT w.eye_id, w.posted_from, w.posted_until, (w.posted_from IS NULL OR w.posted_from <= $4) AND (w.posted_until IS NULL OR w.posted_until > $4) AS there
			FROM watch_posts w WHERE w.org_id = $1 AND w.address_space_id = k.space AND w.cidr >>= i.ip::inet) p
		LEFT JOIN LATERAL (SELECT min(m.since) AS since, max(m.until) AS until FROM (
				SELECT o.last_heard_at AS since, coalesce(o.ended_at, 'infinity') AS until FROM eye_outages o WHERE o.org_id = $1 AND o.eye_id = p.eye_id
				UNION ALL SELECT g.lost_from, g.lost_to FROM collection_gaps g WHERE g.org_id = $1 AND g.eye_id = p.eye_id AND g.lost_to >= $4) m
			WHERE m.since <= $4 AND m.until >= $4 AND m.until - m.since > interval '5 minutes') m ON p.there) x`

// sureThen says of the holder h whether it surely had the address at the time $4, and when it was seen there before and
// after that, given what unwatchedThen says as w. Having it goes on for a while after it was last seen, as long as
// nobody has it instead: for as long as it takes to look a few times, and up to two hours.
const sureThen = `
	SELECT s.before, s.after, NOT coalesce(w.unwatched, false)
		AND (h.last_held >= $4 OR h.closed_at IS NULL AND h.last_held >= $4::timestamptz - s.slack)
		AND (coalesce(s.before, s.after) IS NULL OR coalesce(s.before >= $4::timestamptz - s.slack, false) OR coalesce(s.after <= $4::timestamptz + s.slack, false))
		AND NOT EXISTS (SELECT 1 FROM (` + claimed + `) c
			WHERE coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = c.device_id), c.device_id)
				<> coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = h.device_id), h.device_id)) AS certain
	FROM (SELECT least(greatest(interval '15 minutes', 2.5 * h.source_interval), interval '2 hours') AS slack,
		(SELECT max(o.seen_at) FROM sightings o WHERE o.org_id = $1 AND o.address_space_id = k.space AND o.ip = i.ip::inet AND o.mac = ANY (h.macs) AND o.seen_at BETWEEN h.opened_at AND $4) AS before,
		(SELECT min(o.seen_at) FROM sightings o WHERE o.org_id = $1 AND o.address_space_id = k.space AND o.ip = i.ip::inet AND o.mac = ANY (h.macs) AND o.seen_at BETWEEN $4 AND h.last_held) AS after) s`

// ListAddressHolders implements the service.
func (s addressService) ListAddressHolders(ctx context.Context, req *connect.Request[apiv1.ListAddressHoldersRequest]) (*connect.Response[apiv1.ListAddressHoldersResponse], error) {
	r, orgID := req.Msg, caller(ctx).orgID
	ip, err := netip.ParseAddr(strings.TrimSpace(r.GetIp()))
	if err != nil || ip.Zone() != "" {
		return nil, refuse(connect.CodeInvalidArgument, "%q isn't an IP address", brief(r.GetIp()))
	}
	if r.GetAt() != nil && r.GetAt().CheckValid() != nil {
		return nil, refuse(connect.CodeInvalidArgument, "that isn't a time")
	}
	at := timeOf(r.GetAt())
	if at != nil && at.After(s.now()) {
		return nil, refuse(connect.CodeInvalidArgument, "nobody knows who will have it")
	}
	start, err := startOf(r.GetCursor())
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT address_space_id FROM address_spaces WHERE org_id = $1 AND ($2 = '' OR address_space_id = $2)`, orgID, r.GetAddressSpaceId())
	if err != nil {
		return nil, fmt.Errorf("listing address spaces: %w", err)
	}
	spaces, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("listing address spaces: %w", err)
	}
	if len(spaces) == 0 && r.GetAddressSpaceId() != "" {
		return nil, refuse(connect.CodeNotFound, "there's no such address space")
	}
	rows, err = s.pool.Query(ctx, `
		SELECT d.device_id, coalesce(`+calledName+`, ''), d.status = 'retired', s.address_space_id, s.name, coalesce(h.mac::text, ''), h.opened_at, h.last_held, h.closed_at,
			coalesce(h.close_reason, ''), h.contested, v.before, v.after, coalesce(v.certain, false),
			(SELECT `+inventory.Remembered+` FROM bindings b WHERE b.org_id = $1 AND b.binding_id = h.binding_id AND $4::timestamptz IS NULL)
		FROM (SELECT $2::text AS ip) i CROSS JOIN unnest($3::text[]) k (space)
		LEFT JOIN LATERAL (`+unwatchedThen+`) w ON $4::timestamptz IS NOT NULL
		CROSS JOIN LATERAL (`+everHeld+`) h
		LEFT JOIN LATERAL (`+sureThen+`) v ON $4::timestamptz IS NOT NULL
		JOIN address_spaces s ON s.org_id = $1 AND s.address_space_id = k.space
		LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = h.device_id
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(a.new_device_id, h.device_id) AND d.status <> 'merged'
		WHERE $4::timestamptz IS NULL OR h.opened_at <= $4 AND (h.closed_at IS NULL OR h.closed_at >= $4)
		ORDER BY h.closed_at DESC NULLS FIRST, h.opened_at DESC, h.binding_id COLLATE "C" OFFSET $5 LIMIT $6`, orgID, ip.Unmap().String(), spaces, at, start, holdersPage+1)
	if err != nil {
		return nil, fmt.Errorf("reading who had an address: %w", err)
	}
	resp := &apiv1.ListAddressHoldersResponse{}
	if resp.Holders, err = pgx.CollectRows(rows, scanHolder); err != nil {
		return nil, fmt.Errorf("reading who had an address: %w", err)
	}
	if at != nil && start == 0 {
		if err := s.around(ctx, orgID, ip.Unmap().String(), spaces, *at, resp); err != nil {
			return nil, err
		}
	}
	if at == nil && start == 0 {
		if resp.AlsoUsing, err = s.alsoUsing(ctx, orgID, ip.Unmap().String(), spaces); err != nil {
			return nil, err
		}
	}
	if len(resp.GetHolders()) > holdersPage {
		resp.Holders, resp.NextCursor = resp.GetHolders()[:holdersPage], strconv.Itoa(start+holdersPage)
	}
	return connect.NewResponse(resp), nil
}

// alsoUsing are those who share an address with whoever has it now, with the last time that each was seen there.
func (s *Server) alsoUsing(ctx context.Context, orgID, ip string, spaces []string) ([]*apiv1.AddressHolder, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT DISTINCT ON (s.name, s.address_space_id, d.device_id) d.device_id, coalesce(`+calledName+`, ''), d.status = 'retired', s.address_space_id, s.name, coalesce(b.mac::text, ''),
			b.opened_at, least(b.last_held, b.closed_at), NULL::timestamptz, '', true, NULL::timestamptz, NULL::timestamptz, false, NULL::timestamptz
		FROM shared_addresses x JOIN address_spaces s USING (org_id, address_space_id)
		LEFT JOIN device_aliases h ON h.org_id = $1 AND h.old_device_id = x.holder_device_id
		LEFT JOIN device_aliases o ON o.org_id = $1 AND o.old_device_id = x.other_device_id
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(o.new_device_id, x.other_device_id) AND d.device_id <> coalesce(h.new_device_id, x.holder_device_id) AND d.status <> 'merged'
		JOIN bindings b ON b.org_id = $1 AND b.address_space_id = x.address_space_id AND b.ip = x.ip AND b.device_id = x.other_device_id
		WHERE x.org_id = $1 AND x.ip = $2::inet AND x.address_space_id = ANY ($3)
		ORDER BY s.name, s.address_space_id, d.device_id, least(b.last_held, b.closed_at) DESC`, orgID, ip, spaces)
	list, err := pgx.CollectRows(rows, scanHolder)
	if err != nil {
		return nil, fmt.Errorf("reading who shares an address: %w", err)
	}
	return list, nil
}

func scanHolder(row pgx.CollectableRow) (*apiv1.AddressHolder, error) {
	h := &apiv1.AddressHolder{Device: &apiv1.Named{}, AddressSpace: &apiv1.Named{}}
	var from, last time.Time
	var to, before, after, remembered *time.Time
	err := row.Scan(&h.Device.Id, &h.Device.Name, &h.Retired, &h.AddressSpace.Id, &h.AddressSpace.Name, &h.Mac, &from, &last, &to, &h.EndedBecause, &h.Contested, &before, &after, &h.Certain, &remembered)
	h.From, h.LastSeenAt, h.To, h.SeenBefore, h.SeenAfter, h.RememberedSince = timestamp(&from), timestamp(&last), timestamp(to), timestamp(before), timestamp(after), timestamp(remembered)
	return h, err
}

// around adds what makes an answer about some time less sure: who else it could have been, and whether anybody was
// looking.
func (s *Server) around(ctx context.Context, orgID, ip string, spaces []string, at time.Time, resp *apiv1.ListAddressHoldersResponse) error {
	resp.WatchingForgotten = s.now().Sub(at) > inventory.MissedKept
	rows, err := s.pool.Query(ctx, `
		SELECT d.device_id, coalesce(`+calledName+`, ''), d.status = 'retired', s.address_space_id, s.name, coalesce(o.mac::text, ''), o.opened_at, o.last_held, o.closed_at,
			coalesce(o.close_reason, ''), false, NULL::timestamptz, NULL::timestamptz, false, NULL::timestamptz
		FROM (SELECT $2::text AS ip) i CROSS JOIN unnest($3::text[]) k (space)
		CROSS JOIN LATERAL (
			(SELECT 1 AS n, c.device_id, c.mac, c.opened_at, c.closed_at AS last_held, c.closed_at, 'contested' AS close_reason FROM (`+claimed+`) c ORDER BY c.closed_at DESC, c.binding_id LIMIT 5)
			UNION ALL (SELECT 2, h.device_id, h.mac, h.opened_at, h.last_held, h.closed_at, h.close_reason FROM (`+everHeld+`) h WHERE h.opened_at > $4 ORDER BY h.opened_at, h.binding_id LIMIT 1)
			UNION ALL (SELECT 3, h.device_id, h.mac, h.opened_at, h.last_held, h.closed_at, h.close_reason FROM (`+everHeld+`) h WHERE h.closed_at < $4 ORDER BY h.closed_at DESC, h.binding_id LIMIT 1)) o
		JOIN address_spaces s ON s.org_id = $1 AND s.address_space_id = k.space
		LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = o.device_id
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(a.new_device_id, o.device_id) AND d.status <> 'merged'
		ORDER BY s.name, s.address_space_id, o.n, o.closed_at DESC NULLS FIRST, d.device_id`, orgID, ip, spaces, at)
	if err != nil {
		return fmt.Errorf("reading who else had an address: %w", err)
	}
	others, err := pgx.CollectRows(rows, scanHolder)
	if err != nil {
		return fmt.Errorf("reading who else had an address: %w", err)
	}
	for _, o := range others {
		here := func(h *apiv1.AddressHolder) bool { return h.GetAddressSpace().GetId() == o.GetAddressSpace().GetId() }
		same := func(h *apiv1.AddressHolder) bool { return here(h) && h.GetDevice().GetId() == o.GetDevice().GetId() }
		// Whoever was seen with it afterwards too had it all along, as far as anybody can tell.
		settled := func(h *apiv1.AddressHolder) bool {
			return here(h) && (h.GetCertain() || !h.GetLastSeenAt().AsTime().Before(at))
		}
		switch {
		case slices.ContainsFunc(resp.GetHolders(), same), slices.ContainsFunc(resp.GetOthers(), same):
		case o.GetEndedBecause() != "contested" && slices.ContainsFunc(resp.GetHolders(), settled):
		case o.GetTo() != nil && o.GetTo().AsTime().Before(at) && o.GetEndedBecause() != "contested" && slices.ContainsFunc(resp.GetHolders(), here):
		default:
			resp.Others = append(resp.Others, o)
		}
	}

	rows, err = s.pool.Query(ctx, `
		SELECT s.address_space_id, s.name, w.since, w.until, e.eye_id, e.name
		FROM (SELECT $2::text AS ip) i CROSS JOIN unnest($3::text[]) k (space) CROSS JOIN LATERAL (`+unwatchedThen+`) w
		JOIN address_spaces s ON s.org_id = $1 AND s.address_space_id = k.space
		LEFT JOIN eyes e ON e.org_id = $1 AND e.eye_id = ANY (w.eyes)
		WHERE w.unwatched ORDER BY s.name, s.address_space_id, lower(e.name), e.eye_id`, orgID, ip, spaces, at)
	if err != nil {
		return fmt.Errorf("asking who looked at an address: %w", err)
	}
	var space apiv1.Named
	var from, to *time.Time
	var eye, name *string
	if _, err := pgx.ForEachRow(rows, []any{&space.Id, &space.Name, &from, &to, &eye, &name}, func() error {
		n := len(resp.GetUnwatched())
		if n == 0 || resp.Unwatched[n-1].GetAddressSpace().GetId() != space.GetId() {
			resp.Unwatched = append(resp.Unwatched, &apiv1.UnwatchedAddress{AddressSpace: &apiv1.Named{Id: space.GetId(), Name: space.GetName()}, From: timestamp(from), To: timestamp(to)})
			n++
		}
		if eye != nil {
			resp.Unwatched[n-1].Eyes = append(resp.Unwatched[n-1].Eyes, &apiv1.Named{Id: *eye, Name: *name})
		}
		return nil
	}); err != nil {
		return fmt.Errorf("asking who looked at an address: %w", err)
	}
	return nil
}

// holdersThen finds out who had the addresses at some time, for the lookup API. If several did, it's the one
// that was seen with it then, or else the last one that began. Unlike for who has it now, retired devices
// count: they had it.
func (s *Server) holdersThen(ctx context.Context, orgID string, spaces []indexer.Ref, ips []netip.Addr, at time.Time) ([]holder, error) {
	texts := make([]string, len(ips))
	for i, ip := range ips {
		texts[i] = ip.String()
	}
	rows, err := s.pool.Query(ctx, `
		SELECT i.n - 1, k.n - 1, d.device_id, d.version, h.binding_id, h.generation, h.contested, h.closed_at, h.last_held, h.opened_at, coalesce(h.mac::text, ''), d.first_seen, d.last_seen, v.certain
		FROM unnest($3::text[]) WITH ORDINALITY i (ip, n) CROSS JOIN unnest($2::text[]) WITH ORDINALITY k (space, n)
		CROSS JOIN LATERAL (
			SELECT * FROM (`+everHeld+`) e WHERE e.opened_at <= $4 AND (e.closed_at IS NULL OR e.closed_at >= $4)
			ORDER BY e.closed_at IS NULL OR e.last_held >= $4 DESC, e.opened_at DESC, e.binding_id LIMIT 1
		) h
		CROSS JOIN LATERAL (`+unwatchedThen+`) w
		CROSS JOIN LATERAL (`+sureThen+`) v
		LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = h.device_id
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(a.new_device_id, h.device_id) AND d.status <> 'merged'
		ORDER BY i.n, k.n`, orgID, idsOf(spaces), texts, at)
	if err != nil {
		return nil, fmt.Errorf("looking up addresses of the past: %w", err)
	}
	holders, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (h holder, err error) {
		var space int
		then := &heldThen{}
		err = row.Scan(&h.request, &space, &h.deviceID, &h.version, &h.bindingID, &h.generation, &h.contested, &then.to, &h.lastHeld, &then.from, &then.mac, &then.firstSeen, &then.lastSeen, &then.certain)
		if err == nil {
			h.space, h.closed, h.then = spaces[space], then.to != nil, then
		}
		return h, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking up addresses of the past: %w", err)
	}
	return holders, nil
}

// heldThen is what's known about somebody who had an address at some time.
type heldThen struct {
	from                time.Time
	to                  *time.Time // nil: the device still has it
	certain             bool
	mac                 string
	firstSeen, lastSeen time.Time
}

// retired stands in for a device that isn't in the inventory any more.
func (h holder) retired() indexer.Document {
	d := indexer.Document{DeviceID: h.deviceID, Status: "retired", FirstSeen: h.then.firstSeen, LastSeen: h.then.lastSeen}
	if h.then.mac != "" {
		d.MACs = []string{h.then.mac}
	}
	return d
}

// aboutTime reads the time that a lookup is about. nil is now.
func (s *Server) aboutTime(text string) (*time.Time, error) {
	if text == "" {
		return nil, nil
	}
	at, err := time.Parse(time.RFC3339, text)
	switch {
	case err != nil:
		return nil, errors.New(`a time is like 2026-03-01T14:05:00Z`)
	case at.After(s.now()):
		return nil, errors.New("nobody knows who will have the address")
	}
	return &at, nil
}
