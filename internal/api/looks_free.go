package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/looksfree"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// freeDays is how far back the evidence is read. Days needn't follow each other, so it's more than those that count.
const freeDays = 100

// readFree reads what it takes to say that an address looks free: see the package looksfree.
func (r *listedRange) readFree(ctx context.Context, tx pgx.Tx, orgID string) error {
	since := r.now.UTC().AddDate(0, 0, -freeDays).Format(dayLayout)
	f := &looksfree.Range{Now: r.now}
	r.free = f

	rows, _ := tx.Query(ctx, `SELECT DISTINCT network(set_masklen(y.ip, y.prefix_length))::cidr FROM eye_addresses y JOIN ranges g ON g.org_id = y.org_id AND g.eye_id = y.eye_id AND g.interface = y.interface
			WHERE y.org_id = $1 AND g.address_space_id = $2 AND g.kind = 'attached' AND NOT y.containers AND y.up AND family(y.ip) = 4 AND y.prefix_length BETWEEN 1 AND 30 AND network(set_masklen(y.ip, y.prefix_length)) && $3::cidr
		UNION SELECT DISTINCT network(set_masklen(a.ip, a.prefix_length))::cidr FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
			WHERE a.org_id = $1 AND a.address_space_id = $2 AND `+inventory.InService("d")+` AND family(a.ip) = 4 AND a.prefix_length BETWEEN 1 AND 30 AND network(set_masklen(a.ip, a.prefix_length)) && $3::cidr`, orgID, r.space.id, r.net)
	var err error
	if f.Networks, err = pgx.CollectRows(rows, pgx.RowTo[netip.Prefix]); err != nil {
		return fmt.Errorf("reading which networks there are: %w", err)
	}

	rows, _ = tx.Query(ctx, `SELECT eye_id, kind = 'attached', array_agg(cidr ORDER BY cidr) FROM ranges WHERE org_id = $1 AND address_space_id = $2 AND cidr && $3::cidr GROUP BY eye_id, kind = 'attached' ORDER BY eye_id, kind = 'attached' DESC`, orgID, r.space.id, r.net)
	type eyeRow struct {
		ID       string
		Attached bool
		Ranges   []netip.Prefix
	}
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eyeRow])
	if err != nil {
		return fmt.Errorf("reading which eyes look at a range: %w", err)
	}
	f.Eyes = make([]looksfree.Eye, len(eyes))
	bySource := make(map[sweepSource]*looksfree.Eye, len(eyes))
	for i, y := range eyes {
		e := &f.Eyes[i]
		e.Attached, e.Ranges = y.Attached, y.Ranges
		e.Coverage = map[netip.Prefix]map[looksfree.Day]looksfree.Coverage{}
		bySource[sweepSource{y.ID, y.Attached}] = e
	}
	if err := r.readSweeps(ctx, tx, orgID, bySource); err != nil {
		return err
	}
	r.findSpecial()
	for i, y := range eyes {
		if !y.Attached {
			r.routed = true
		}
		e := &f.Eyes[i]
		e.IndexSweeps()
		if err := r.readRouters(ctx, tx, orgID, y.ID, since, e); err != nil {
			return err
		}
		for _, p := range y.Ranges {
			if p.Bits() > r.net.Bits() && !slices.Contains(r.special, p) {
				r.special = append(r.special, p)
			}
		}
	}

	if p := r.dhcpPart; p != nil {
		d := &looksfree.DHCP{Said: looksfree.Said{At: p.GetAt().AsTime()}}
		var rogue *time.Time
		if err := tx.QueryRow(ctx, `SELECT max(s.last_seen) FROM dhcp_servers s JOIN ranges g ON g.org_id = s.org_id AND g.eye_id = s.eye_id AND g.interface = s.interface
			WHERE s.org_id = $1 AND NOT s.allowed AND g.address_space_id = $2 AND g.cidr && $3::cidr`, orgID, r.space.id, r.net).Scan(&rogue); err != nil {
			return fmt.Errorf("looking for unknown DHCP servers: %w", err)
		}
		if rogue != nil {
			d.Rogue = *rogue
		}
		for _, s := range r.signs {
			if s.leased != 0 && !s.dhcp {
				d.Outside = max(d.Outside, looksfree.Day(s.leased))
			}
		}
		f.DHCP = d
	}
	var at time.Time
	by := &apiv1.Named{}
	switch err := tx.QueryRow(ctx, `SELECT a.said_by, u.username, a.said_at FROM all_reachable a JOIN users u ON u.org_id = a.org_id AND u.user_id = a.said_by
		WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.cidr = $3`, orgID, r.space.id, r.net).Scan(&by.Id, &by.Name, &at); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return fmt.Errorf("reading whether all devices reach each other: %w", err)
	default:
		r.reach = &apiv1.AllReachable{By: by, At: timestamp(&at)}
		f.Reach = &looksfree.Said{At: at}
	}
	return nil
}

type sweepSource struct {
	eye      string
	attached bool
}

// Read days with the same network, source, location and exclusions together. For a large range this avoids
// sending and decoding the same columns tens of thousands of times. Hours, replies and samples
// can change every day. PostgreSQL can stack nonempty samples of the same shape in a single array.
func (r *listedRange) readSweeps(ctx context.Context, tx pgx.Tx, orgID string, sources map[sweepSource]*looksfree.Eye) error {
	rows, _ := tx.Query(ctx, `SELECT cidr, eye_id, method = 'arp_sweep', skipped, places, gateways::text[],
			array_agg(day ORDER BY day), array_agg((hours & named & ~spoken_for) ORDER BY day),
			array_agg(answered ORDER BY day), array_agg(sample ORDER BY day) FILTER (WHERE cardinality(sample) > 0)
		FROM range_days WHERE org_id = $1 AND address_space_id = $2 AND cidr && $3::cidr
		GROUP BY cidr, eye_id, method, skipped, places, gateways, array_dims(sample)
		ORDER BY cidr, eye_id, method`, orgID, r.space.id, r.net)
	type observation struct {
		eye   *looksfree.Eye
		swept looksfree.Swept
	}
	byDay := make(map[day][]*observation)
	counts := make(map[*looksfree.Eye]int)
	var total int
	var s looksfree.Swept
	var source sweepSource
	var dates []time.Time
	var hours, replies []int32
	var samples pgtype.FlatArray[int32]
	_, err := pgx.ForEachRow(rows, []any{&s.Net, &source.eye, &source.attached, &s.Skipped, &s.Places, &s.Gateways, &dates, &hours, &replies, &samples}, func() error {
		eye := sources[source]
		if eye != nil {
			counts[eye] += len(dates)
		}
		total += len(dates)
		// The four aggregates share the same unique day order. FlatArray keeps the samples
		// contiguous. A group of empty samples has width zero.
		width := len(samples) / len(dates)
		group := make([]observation, len(dates))
		for i, date := range dates {
			d := dayOf(date)
			s.On = looksfree.Day(d)
			s.Hours = uint32(hours[i]) //nolint:gosec // 24 bits
			s.Others = int(replies[i])
			s.Sample = samples[i*width : (i+1)*width : (i+1)*width]
			group[i] = observation{eye, s}
			byDay[d] = append(byDay[d], &group[i])
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("reading when a range was looked at: %w", err)
	}
	// Each (network, eye, method) occurs at most once on a given day. The query supplies this
	// order within a day. Restore the days newest first for both kinds of history.
	// All days count toward silence. Only a current eye's matching method can support a free address.
	r.looks = make([]goneThrough, 0, total)
	for e, n := range counts {
		e.Sweeps = make([]looksfree.Swept, 0, n)
	}
	for _, d := range slices.Backward(slices.Sorted(maps.Keys(byDay))) {
		for _, o := range byDay[d] {
			s := o.swept
			r.looks = append(r.looks, goneThrough{on: d, net: s.Net, skipped: s.Skipped})
			if e := o.eye; e != nil {
				e.Sweeps = append(e.Sweeps, s)
			}
		}
	}
	return nil
}

// networkRouters are the routers of the networks that a range is in. $2 is the address space, $3 the range, $4 the eye,
// $5 one month ago, $6 the enclosing networks (f.Networks or [$3]), and $7 whether the eye is attached.
//
// Those that are read have an interface there, and one in another network too: a switch that's only managed there isn't
// asked, because it knows hardly anybody. The others are only known by an address that somebody names: the eye's gateway, a
// router that DHCP names, to an eye or in a server's own list, or an active virtual gateway (named as a gateway on attached ranges, or any in the subnet on routed
// ranges), behind which there have to be at least two routers that are read on that subnet.
var networkRouters = `
	WITH near AS (
		SELECT DISTINCT a.infrastructure_device_id, a.ip, network(set_masklen(a.ip, a.prefix_length))::cidr AS net
		FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE a.org_id = $1 AND a.address_space_id = $2 AND ` + inventory.InService("d") + ` AND family(a.ip) = 4
			AND a.prefix_length BETWEEN 1 AND 30 AND network(set_masklen(a.ip, a.prefix_length)) && $3::cidr AND d.poller_eye_id IS NOT NULL
	), named AS (
		SELECT g.ip FROM eye_gateways g JOIN ranges x ON x.org_id = g.org_id AND x.eye_id = g.eye_id AND x.interface = g.interface
			WHERE g.org_id = $1 AND g.eye_id = $4 AND x.address_space_id = $2 AND x.cidr && $3::cidr AND family(g.ip) = 4
				AND g.ip <<= ANY ($6::cidr[])
		UNION SELECT g.ip FROM dhcp_gateways g JOIN ranges x ON x.org_id = g.org_id AND x.eye_id = g.eye_id AND x.interface = g.interface
			WHERE g.org_id = $1 AND x.address_space_id = $2 AND x.cidr && $3::cidr AND g.named_on >= $5::text::date
				AND g.ip <<= ANY ($6::cidr[])
		UNION SELECT g.ip FROM dhcp_scopes c JOIN lease_servers s USING (org_id, server_id) CROSS JOIN LATERAL unnest(c.gateways) AS g (ip)
			WHERE c.org_id = $1 AND s.address_space_id = $2 AND s.removed_at IS NULL AND c.active AND c.network && $3::cidr AND c.given_at >= $5::text::date
				AND g.ip <<= ANY ($6::cidr[])
	), virtual AS (
		SELECT DISTINCT v.ip FROM virtual_gateways v
		WHERE v.org_id = $1 AND v.address_space_id = $2 AND v.ip <<= ANY ($6::cidr[]) AND v.last_seen >= $5::text::date
			AND (NOT $7::boolean OR v.ip IN (SELECT ip FROM named))
	), knows AS (
		SELECT DISTINCT n.infrastructure_device_id FROM near n
		WHERE n.ip IN (SELECT ip FROM named) OR EXISTS (SELECT 1 FROM infrastructure_addresses o WHERE o.org_id = $1 AND o.infrastructure_device_id = n.infrastructure_device_id
			AND family(o.ip) = 4 AND o.prefix_length BETWEEN 1 AND 31 AND NOT network(set_masklen(o.ip, o.prefix_length)) && n.net)
	), virtual_short AS (
		SELECT EXISTS (
			SELECT 1 FROM virtual v
			WHERE (SELECT count(DISTINCT n.infrastructure_device_id) FROM near n JOIN knows USING (infrastructure_device_id) WHERE v.ip <<= n.net) < 2
		) AS short
	)
	SELECT ARRAY(SELECT infrastructure_device_id FROM knows ORDER BY 1),
		EXISTS (SELECT 1 FROM named m WHERE m.ip NOT IN (SELECT ip FROM virtual) AND m.ip NOT IN (SELECT n.ip FROM near n JOIN knows USING (infrastructure_device_id)))
		OR (SELECT short FROM virtual_short)`

func (r *listedRange) readRouters(ctx context.Context, tx pgx.Tx, orgID, eye, since string, e *looksfree.Eye) error {
	var ids []string
	month := r.now.UTC().AddDate(0, 0, -looksfree.Days).Format(dayLayout)
	enclosing := r.free.Networks
	if len(enclosing) == 0 {
		enclosing = []netip.Prefix{r.net}
	}
	if err := tx.QueryRow(ctx, networkRouters, orgID, r.space.id, r.net, eye, month, enclosing, e.Attached).Scan(&ids, &e.Unread); err != nil {
		return fmt.Errorf("reading which routers a range has: %w", err)
	}
	e.Unread = e.Unread || len(ids) == 0
	for _, id := range ids {
		// Every expected context of this router in this address space must be read; a missing context row on a day means
		// that context was not read on that day.
		rows, _ := tx.Query(ctx, `
			SELECT '' AS context FROM infrastructure_devices
				WHERE org_id = $1 AND infrastructure_device_id = $2 AND address_space_id = $3 AND poller_eye_id IS NOT NULL AND `+inventory.InService("infrastructure_devices")+`
			UNION ALL SELECT 'vrf ' || v.vrf FROM infrastructure_vrfs v JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
				WHERE v.org_id = $1 AND v.infrastructure_device_id = $2 AND v.address_space_id = $3 AND d.poller_eye_id IS NOT NULL AND `+inventory.InService("d")+`
			ORDER BY 1`, orgID, id, r.space.id)
		contexts, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("reading which contexts a router has: %w", err)
		}
		if len(contexts) == 0 {
			e.Unread = true
			continue
		}
		rows, _ = tx.Query(ctx, `SELECT started_at FROM infrastructure_starts WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY started_at`, orgID, id)
		starts, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
		if err != nil {
			return fmt.Errorf("reading when a router started: %w", err)
		}
		byCtx := make(map[string]*looksfree.Router, len(contexts))
		for _, c := range contexts {
			byCtx[c] = &looksfree.Router{Read: map[looksfree.Day]uint32{}, Told: map[looksfree.Day]uint32{}, Starts: starts}
		}
		rows, _ = tx.Query(ctx, `SELECT context, day, hours & named, told FROM router_days WHERE org_id = $1 AND infrastructure_device_id = $2 AND context = ANY ($3) AND day >= $4::text::date`, orgID, id, contexts, since)
		var ctxName string
		var on time.Time
		var read, told int32
		if _, err := pgx.ForEachRow(rows, []any{&ctxName, &on, &read, &told}, func() error {
			if x := byCtx[ctxName]; x != nil {
				x.Read[looksfree.DayOf(on)], x.Told[looksfree.DayOf(on)] = uint32(read), uint32(told) //nolint:gosec // 24 bits
			}
			return nil
		}); err != nil {
			return fmt.Errorf("reading when a router was read: %w", err)
		}
		for _, c := range contexts {
			e.Routers = append(e.Routers, *byCtx[c])
		}
	}

	// Who answered the eye on each day, and whom of them the routers list, per real network.
	var realNets, subNets []netip.Prefix
	var masks []string
	for _, p := range r.free.Networks {
		p = p.Masked()
		if p.Bits() > 30 || !p.Overlaps(r.net) {
			continue
		}
		sub := p
		if r.net.Bits() > sub.Bits() {
			sub = r.net
		}
		realNets, subNets, masks = append(realNets, p), append(subNets, sub), append(masks, prefixMask256(sub))
	}
	if len(realNets) > 0 {
		rows, _ := tx.Query(ctx, `
			WITH want AS (
				SELECT real_net, sub_net, mask FROM unnest($6::cidr[], $7::cidr[], $8::bit(256)[]) u (real_net, sub_net, mask)
			), eye AS (
				SELECT net, day, bit_or(hosts) AS hosts FROM eye_answers
				WHERE org_id = $1 AND address_space_id = $2 AND eye_id = $3 AND net && $4::cidr AND day >= $5::text::date
					AND how IN ('arp_sweep', 'ip_sweep') GROUP BY net, day
			), rtr AS (
				SELECT net, day, bit_or(hosts) AS hosts FROM router_answers
				WHERE org_id = $1 AND address_space_id = $2 AND net && $4::cidr AND day >= $5::text::date
					AND infrastructure_device_id = ANY ($9) GROUP BY net, day
			)
			SELECT w.real_net, a.day, sum(bit_count(a.hosts & w.mask))::integer,
				sum(bit_count(a.hosts & w.mask & coalesce(k.hosts, repeat('0', 256)::bit(256))))::integer
			FROM want w JOIN eye a ON a.net && w.sub_net LEFT JOIN rtr k ON k.net = a.net AND k.day = a.day
			GROUP BY w.real_net, a.day`, orgID, r.space.id, eye, r.net, since, realNets, subNets, masks, ids)
		var realNet netip.Prefix
		var on time.Time
		var answered, known int
		if _, err := pgx.ForEachRow(rows, []any{&realNet, &on, &answered, &known}, func() error {
			realNet = realNet.Masked()
			if e.Coverage[realNet] == nil {
				e.Coverage[realNet] = map[looksfree.Day]looksfree.Coverage{}
			}
			e.Coverage[realNet][looksfree.DayOf(on)] = looksfree.Coverage{Answered: answered, Known: known}
			return nil
		}); err != nil {
			return fmt.Errorf("reading how many hosts the routers know: %w", err)
		}
	}

	rows, _ := tx.Query(ctx, `SELECT hidden_on FROM hidden_hosts WHERE org_id = $1 AND address_space_id = $2 AND eye_id = $3 AND ip <<= $4::cidr AND hidden_on >= $5::text::date`, orgID, r.space.id, eye, r.net, month)
	var on time.Time
	if _, err := pgx.ForEachRow(rows, []any{&on}, func() error { e.Hidden = append(e.Hidden, looksfree.DayOf(on)); return nil }); err != nil {
		return fmt.Errorf("reading who's hidden from an eye: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM address_signs WHERE org_id = $1 AND address_space_id = $2 AND ip <<= $3::cidr AND listed_on >= $4::text::date`, orgID, r.space.id, r.net, month).Scan(&e.Listed); err != nil {
		return fmt.Errorf("reading how many hosts the routers list: %w", err)
	}
	return nil
}

// prefixMask256 returns a 256-bit mask selecting the host offsets of sub within its /24.
func prefixMask256(sub netip.Prefix) string {
	var bits [256]byte
	if sub.Bits() <= 24 {
		for i := range bits {
			bits[i] = '1'
		}
		return string(bits[:])
	}
	for i := range bits {
		bits[i] = '0'
	}
	start := int(sub.Masked().Addr().As4()[3])
	size := 1 << (32 - sub.Bits())
	for i := start; i < start+size && i < 256; i++ {
		bits[i] = '1'
	}
	return string(bits[:])
}

// verdict is whether an address looks free. Without a sign of anybody, it's the same for all addresses about which the same is known, and that
// can be tens of thousands.
func (r *listedRange) verdict(ip netip.Addr, sign looksfree.Day) looksfree.Verdict {
	key, cacheable := r.quietKey(ip)
	if sign != 0 || !cacheable {
		return r.free.Address(ip, sign)
	}
	v, known := r.verdicts[key]
	if !known {
		if r.verdicts == nil {
			r.verdicts = map[quietKey]looksfree.Verdict{}
		}
		v = r.free.Address(ip, sign)
		r.verdicts[key] = v
	}
	return v
}

// looksFree adds to a silent address whether it looks free.
func (r *listedRange) looksFree(ip netip.Addr, s *signsOf, out *apiv1.AddressStretch) {
	if r.free == nil || out.GetState() != apiv1.AddressStretch_STATE_SILENT {
		return
	}
	v := r.verdict(ip, s.sign())
	if out.LooksFree = v.Free; v.Free {
		out.FreeSince = day(v.Since).String() //nolint:gosec // days
	}
}

// sign is the last day with a sign of anybody, whatever it was. Having let go of an address counts as one on the day before,
// because the days from then on count.
func (s *signsOf) sign() looksfree.Day {
	if s == nil {
		return 0
	}
	last := max(s.seen, s.spokenFor, s.listed, s.leased, s.entered, s.asked)
	if s.held {
		last = max(last, dayOf(s.lastHeld))
	}
	if !s.letGo.IsZero() {
		last = max(last, dayOf(s.letGo)-1)
	}
	return looksfree.Day(last)
}

var lacks = map[looksfree.Lack]apiv1.ListRangeAddressesResponse_Lack{
	looksfree.NoNetwork: apiv1.ListRangeAddressesResponse_LACK_NO_NETWORK, looksfree.DHCPUnknown: apiv1.ListRangeAddressesResponse_LACK_DHCP_UNKNOWN,
	looksfree.DHCPOutdated: apiv1.ListRangeAddressesResponse_LACK_DHCP_OUTDATED, looksfree.RouterUnread: apiv1.ListRangeAddressesResponse_LACK_ROUTER_UNREAD,
	looksfree.RouterStartless: apiv1.ListRangeAddressesResponse_LACK_ROUTER_STARTLESS, looksfree.RouterOther: apiv1.ListRangeAddressesResponse_LACK_ROUTER_OTHER,
	looksfree.RouterUntested: apiv1.ListRangeAddressesResponse_LACK_ROUTER_UNTESTED, looksfree.KeptApart: apiv1.ListRangeAddressesResponse_LACK_KEPT_APART,
	looksfree.NobodySaysReach: apiv1.ListRangeAddressesResponse_LACK_NOBODY_SAYS_REACH, looksfree.NotLookedAt: apiv1.ListRangeAddressesResponse_LACK_NOT_LOOKED_AT,
	looksfree.TooFewDays: apiv1.ListRangeAddressesResponse_LACK_TOO_FEW_DAYS, looksfree.DHCPOther: apiv1.ListRangeAddressesResponse_LACK_DHCP_OTHER,
}

// lacking is what every address of a block lacks, how many days have to come, and whether any address relied on all_reachable. If each of them
// lacks something, but not all the same, it's all that any of them lacks.
// An address without any sign that isn't left out stands for all of them.
func (r *listedRange) lacking(p netip.Prefix) (out []apiv1.ListRangeAddressesResponse_Lack, days int, reliedOnReach bool) {
	var common, some []looksfree.Lack
	most, any, free := 0, false, false
	for n := range addressesIn(p) {
		v := r.verdict(after(p.Addr(), n), 0)
		if slices.Contains(v.Lacks, looksfree.LeftOut) {
			continue
		}
		if v.ReliedOnReach {
			reliedOnReach = true
		}
		free = free || v.Free
		for _, l := range v.Lacks {
			// The first and the last address of a network always lack one, and that's nothing about the others.
			if !slices.Contains(some, l) && !r.edge(after(p.Addr(), n)) {
				some = append(some, l)
			}
		}
		if !any {
			common, any = v.Lacks, true
		} else {
			common = slices.DeleteFunc(slices.Clone(common), func(l looksfree.Lack) bool { return !slices.Contains(v.Lacks, l) })
		}
		most = max(most, v.Count)
	}
	if len(common) == 0 && !free {
		common = some
	}
	for _, l := range common {
		if x := lacks[l]; x != 0 {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	if slices.Contains(common, looksfree.TooFewDays) {
		days = looksfree.Days - most
	}
	return out, days, reliedOnReach
}

// SetAllReachable implements the service.
func (s addressService) SetAllReachable(ctx context.Context, req *connect.Request[apiv1.SetAllReachableRequest]) (*connect.Response[apiv1.SetAllReachableResponse], error) {
	who := caller(ctx)
	err := s.changeRange(ctx, req.Msg.GetRangeId(), func(tx pgx.Tx, r *listedRange) error {
		action := "address.all_reachable_said"
		if req.Msg.GetReachable() {
			if by := r.reach; by != nil && s.now().Sub(by.GetAt().AsTime()) < 24*time.Hour {
				leaveOut(ctx) // it holds for 90 days, and one more says nothing new
				return nil
			}
			if _, err := tx.Exec(ctx, `INSERT INTO all_reachable (org_id, address_space_id, cidr, said_by, said_at) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (org_id, address_space_id, cidr) DO UPDATE SET said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at`, who.orgID, r.space.id, r.net, who.id, s.now()); err != nil {
				return fmt.Errorf("saying that all devices reach each other: %w", err)
			}
		} else {
			done, err := tx.Exec(ctx, `DELETE FROM all_reachable WHERE org_id = $1 AND address_space_id = $2 AND cidr = $3`, who.orgID, r.space.id, r.net)
			if err != nil {
				return fmt.Errorf("taking back that all devices reach each other: %w", err)
			}
			if done.RowsAffected() == 0 {
				leaveOut(ctx)
				return nil
			}
			action = "address.all_reachable_taken_back"
		}
		return s.record(ctx, tx, logged{action, r.id, r.net.String(), nil})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.SetAllReachableResponse{}), nil
}
