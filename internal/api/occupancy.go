package api

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/results/arrivals"
	"github.com/melonsmasher/panoptes/internal/results/databases"
	"github.com/melonsmasher/panoptes/internal/vulns"
)

const (
	maxOccupied = 50 // ranges
	maxMarks    = 12 // for each range
	// goneFor is how long an address is remembered that nobody has any more.
	goneFor = 30 * 24 * time.Hour
)

type occupancyService struct{ *Server }

// occupied is a range that's looked at.
type occupied struct {
	*apiv1.RangeOccupancy
	first, last netip.Addr
	// size is how many addresses a part has, and 0 for IPv6.
	size int64
}

// partsOf cuts a range into equal parts: how long their prefix is, and how many there are.
func partsOf(p netip.Prefix) (length, count int) {
	switch bits := p.Bits(); {
	case !p.Addr().Is4():
		return 0, 0
	case bits >= 24:
		length = 32
	case bits >= 16:
		length = 24
	default:
		length = bits + 8
	}
	return length, 1 << (length - p.Bits())
}

func lastOf(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}

// ListOccupancy implements the service.
func (s occupancyService) ListOccupancy(ctx context.Context, _ *connect.Request[apiv1.ListOccupancyRequest]) (*connect.Response[apiv1.ListOccupancyResponse], error) {
	orgID := caller(ctx).orgID
	resp := &apiv1.ListOccupancyResponse{}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		all, err := occupiedRanges(ctx, tx, orgID)
		if err != nil {
			return err
		}
		if err := s.unwatchedRanges(ctx, tx, orgID, all); err != nil {
			return err
		}
		resp.Unwatched = unwatchedTogether(all)
		if len(all) > maxOccupied {
			if err := fullest(ctx, tx, orgID, all); err != nil {
				return err
			}
			resp.MoreRanges = uint32(len(all) - maxOccupied) //nolint:gosec // it's positive
			all = all[:maxOccupied]
		}
		if err := s.occupy(ctx, tx, orgID, all); err != nil {
			return err
		}
		if resp.OfflineEyes, err = s.offlineEyes(ctx, tx, orgID); err != nil {
			return err
		}
		byUse(all)
		for _, r := range all {
			resp.Ranges = append(resp.Ranges, r.RangeOccupancy)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// byUse sorts ranges by how many addresses are in use, and then as people would list them.
func byUse(all []occupied) {
	slices.SortStableFunc(all, func(a, b occupied) int { return cmp.Compare(b.InUse, a.InUse) })
}

// occupiedRanges lists the ranges. Several eyes can look at the same one, but not in two address
// spaces.
func occupiedRanges(ctx context.Context, tx pgx.Tx, orgID string) ([]occupied, error) {
	rows, err := tx.Query(ctx, `
		SELECT * FROM (SELECT DISTINCT ON (r.address_space_id, r.cidr) r.range_id, r.cidr, r.site_id, s.name, r.address_space_id, a.name AS space
			FROM ranges r JOIN sites s USING (org_id, site_id) JOIN address_spaces a ON a.org_id = r.org_id AND a.address_space_id = r.address_space_id
			WHERE r.org_id = $1 ORDER BY r.address_space_id, r.cidr, r.created_at, r.range_id) r
		ORDER BY family(cidr), cidr, lower(space), range_id`, orgID)
	if err != nil {
		return nil, fmt.Errorf("listing ranges: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (occupied, error) {
		r := occupied{RangeOccupancy: &apiv1.RangeOccupancy{Site: &apiv1.Named{}, AddressSpace: &apiv1.Named{}}}
		var p netip.Prefix
		if err := row.Scan(&r.RangeId, &p, &r.Site.Id, &r.Site.Name, &r.AddressSpace.Id, &r.AddressSpace.Name); err != nil {
			return r, err
		}
		r.Cidr, r.first, r.last = p.String(), p.Masked().Addr(), lastOf(p)
		if length, count := partsOf(p); count > 0 {
			r.PartPrefix, r.size = uint32(length), 1<<(32-length) //nolint:gosec // 24 to 32
			for _, list := range []*[]uint32{&r.PartsInUse, &r.PartsNew, &r.PartsGone, &r.PartsOpenPorts, &r.PartsWrong} {
				*list = make([]uint32, count)
			}
		}
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing ranges: %w", err)
	}
	return all, nil
}

// rangeArgs are the ranges as arguments of a query, from $2 to $5.
func rangeArgs(orgID string, all []occupied) []any {
	n := len(all)
	spaces, first, last, sizes := make([]string, n), make([]netip.Addr, n), make([]netip.Addr, n), make([]int64, n)
	for i, r := range all {
		spaces[i], first[i], last[i], sizes[i] = r.AddressSpace.Id, r.first, r.last, r.size
	}
	return []any{orgID, spaces, first, last, sizes}
}

const occupiedCTE = `WITH r AS (SELECT * FROM unnest($2::text[], $3::inet[], $4::inet[], $5::bigint[]) WITH ORDINALITY r (space, first, last, size, n)) `

// fullest puts the ranges first that have the most addresses in use.
func fullest(ctx context.Context, tx pgx.Tx, orgID string, all []occupied) error {
	rows, err := tx.Query(ctx, occupiedCTE+`
		SELECT r.n - 1, count(*) FROM r JOIN bindings b ON b.org_id = $1 AND b.address_space_id = r.space AND b.ip BETWEEN r.first AND r.last AND b.closed_at IS NULL
		JOIN devices d ON d.org_id = $1 AND d.device_id = b.device_id AND d.status = 'active'
		WHERE $5 IS NOT NULL GROUP BY r.n`, rangeArgs(orgID, all)...)
	if err != nil {
		return fmt.Errorf("counting the addresses in ranges: %w", err)
	}
	var i int
	var count uint32
	if _, err := pgx.ForEachRow(rows, []any{&i, &count}, func() error { all[i].InUse = count; return nil }); err != nil {
		return fmt.Errorf("counting the addresses in ranges: %w", err)
	}
	byUse(all)
	for _, r := range all {
		r.InUse = 0
	}
	return nil
}

// occupancySQL returns what each part of each range has, and the addresses that are wrong or new. $6 is
// now, $7 since when a device is new, and $8 since when an address is gone.
//
// OFFSET 0 keeps Postgres from having better ideas. It would compare every address with every range,
// and look up every device by itself.
var occupancySQL = occupiedCTE + `,
	held AS MATERIALIZED (
		SELECT r.n, CASE WHEN r.size > 0 THEN (b.ip - r.first) / r.size ELSE 0 END AS part, b.address_space_id, b.ip, b.generation, b.contested,
			d.org_id, d.device_id, d.first_seen, d.status = 'active' AS used
		FROM r CROSS JOIN LATERAL (SELECT * FROM bindings b
			WHERE b.org_id = $1 AND b.address_space_id = r.space AND b.ip BETWEEN r.first AND r.last AND b.closed_at IS NULL OFFSET 0) b
		JOIN (SELECT * FROM devices WHERE org_id = $1 OFFSET 0) d USING (device_id)
	), arrived AS (` + arrivals.Newest("$1", "e.occurred_at > $7") + `
	), ports AS (
		SELECT address_space_id, ip, generation, count(*) AS ports FROM active_services WHERE org_id = $1 GROUP BY 1, 2, 3
	), exploited AS (
		SELECT DISTINCT h.address_space_id, h.ip FROM vuln_kev k JOIN vuln_matches m USING (cve_id)
		JOIN active_services s USING (org_id, address_space_id, ip, transport, port)
		JOIN held h ON h.address_space_id = m.address_space_id AND h.ip = m.ip AND h.generation = s.generation
		WHERE m.org_id = $1 AND m.confidence = 'likely'
			AND NOT EXISTS (SELECT 1 FROM device_last_scans_now l
				WHERE l.org_id = $1 AND l.device_id = h.device_id AND l.address_space_id = h.address_space_id AND l.family = family(h.ip) AND l.in_use)
			AND NOT ` + vulns.Suppressed("$1", "h.device_id", "m.cve_id", "m.port", "$6::timestamptz") + `
		UNION
		SELECT DISTINCT h.address_space_id, h.ip FROM vuln_kev k JOIN active_device_vulns m USING (cve_id)
		JOIN held h ON h.device_id = m.device_id
			AND (m.address_space_id = '' OR m.address_space_id = h.address_space_id)
			AND (m.ip IS NULL OR family(m.ip) = family(h.ip))
		WHERE m.org_id = $1 AND m.confidence = 'likely' AND NOT ` + vulns.Suppressed("$1", "h.device_id", "m.cve_id", "m.port", "$6::timestamptz") + `
	), unlocked AS (
		SELECT DISTINCT address_space_id, ip, generation FROM active_services
		WHERE org_id = $1 AND access = 'open' AND (protocol = ANY ($9::text[]) OR protocol = 'http' AND product = ANY ($10::text[]))
	), here AS MATERIALIZED (
		SELECT h.*, h.first_seen > $7 AND coalesce(w.news, false) AS fresh, CASE WHEN h.contested THEN 0 ELSE coalesce(p.ports, 0) END AS ports,
			h.contested OR e.ip IS NOT NULL OR u.ip IS NOT NULL AS wrong
		FROM held h LEFT JOIN arrived w USING (device_id) LEFT JOIN ports p USING (address_space_id, ip, generation)
		LEFT JOIN exploited e USING (address_space_id, ip) LEFT JOIN unlocked u USING (address_space_id, ip, generation)
	), gone AS (
		SELECT r.n, CASE WHEN r.size > 0 THEN (b.ip - r.first) / r.size ELSE 0 END AS part, count(DISTINCT b.ip) AS gone
		FROM r CROSS JOIN LATERAL (SELECT * FROM bindings b
			WHERE b.org_id = $1 AND b.address_space_id = r.space AND b.ip BETWEEN r.first AND r.last AND b.closed_at > $8 OFFSET 0) b
		WHERE b.close_reason NOT IN ` + neverHeld + ` AND b.device_id IS NOT NULL
			AND NOT EXISTS (SELECT 1 FROM bindings o WHERE o.org_id = $1 AND o.address_space_id = b.address_space_id AND o.ip = b.ip AND o.closed_at IS NULL)
		GROUP BY 1, 2
	), marks AS (
		SELECT *, row_number() OVER (PARTITION BY n ORDER BY wrong DESC, first_seen DESC, ip) AS place FROM here WHERE used AND (wrong OR fresh)
	)
	SELECT n - 1, part, count(*) FILTER (WHERE used), count(*) FILTER (WHERE used AND fresh), count(*) FILTER (WHERE NOT used), coalesce(sum(ports) FILTER (WHERE used), 0)::bigint,
		count(*) FILTER (WHERE used AND wrong), NULL::text, '', '', false, false, 0 AS place FROM here GROUP BY 1, 2
	UNION ALL SELECT n - 1, part, 0, 0, gone, 0, 0, NULL, '', '', false, false, 0 FROM gone
	UNION ALL SELECT n - 1, part, 0, 0, 0, 0, 0, host(ip), device_id, coalesce((SELECT ` + called.Own + ` FROM devices d WHERE d.org_id = m.org_id AND d.device_id = m.device_id), ''), wrong, fresh, place FROM marks m WHERE place <= $11
	ORDER BY place`

// occupy finds out what's at the addresses of some ranges.
func (s *Server) occupy(ctx context.Context, tx pgx.Tx, orgID string, all []occupied) error {
	now := s.minute()
	rows, err := tx.Query(ctx, occupancySQL,
		append(rangeArgs(orgID, all), now, now.Add(-arrivals.NewFor), now.Add(-goneFor), databases.Protocols(), databases.Products(), maxMarks)...)
	if err != nil {
		return fmt.Errorf("counting addresses: %w", err)
	}
	var i, part, place int
	var used, fresh, gone, ports, wrong uint32
	var ip *string
	var device, name string
	var isWrong, isNew bool
	if _, err := pgx.ForEachRow(rows, []any{&i, &part, &used, &fresh, &gone, &ports, &wrong, &ip, &device, &name, &isWrong, &isNew, &place}, func() error {
		r := all[i]
		if ip != nil {
			if r.size > 0 {
				r.Marks = append(r.Marks, &apiv1.OccupancyMark{Part: uint32(part), Ip: *ip, Device: &apiv1.Named{Id: device, Name: name}, Wrong: isWrong, NewToday: isNew}) //nolint:gosec // a part
			}
			return nil
		}
		r.InUse, r.NewToday, r.Gone, r.Wrong = r.InUse+used, r.NewToday+fresh, r.Gone+gone, r.Wrong+wrong
		if r.size > 0 {
			r.PartsInUse[part] += used
			r.PartsNew[part] += fresh
			r.PartsGone[part] += gone
			r.PartsOpenPorts[part] += ports
			r.PartsWrong[part] += wrong
		}
		return nil
	}); err != nil {
		return fmt.Errorf("counting addresses: %w", err)
	}
	return nil
}
