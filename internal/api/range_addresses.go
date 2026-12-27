package api

import (
	"context"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/looksfree"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// What's known of every address of a range: who has it, who had it last, or since when nobody has answered. It says what
// was seen and never that an address is free, because nobody can see what's switched off.

const (
	// largestListed is how large a range can be to be listed address by address.
	largestListed = 16
	// asksForMany is how many addresses somebody asks for who goes through all of them. That says nothing about any. The
	// daily record doesn't keep more for anybody.
	asksForMany = 21

	dayLayout = "2006-01-02"
)

// day is a day in UTC, counted from some day long ago.
type day int32

func dayOf(t time.Time) day { return day(t.Unix() / (24 * 60 * 60)) } //nolint:gosec // it's this century

func (d day) String() string {
	if d == 0 {
		return ""
	}
	return time.Unix(int64(d)*24*60*60, 0).UTC().Format(dayLayout)
}

// ref is something with a name of its own, which can be empty.
type ref struct{ id, name string }

func (r ref) named() *apiv1.Named { return &apiv1.Named{Id: r.id, Name: r.name} }

// signsOf are all signs of anybody at an address.
type signsOf struct {
	// device is the last one that had it.
	device     ref
	mac        string
	open, held bool
	lastHeld   time.Time
	// remembered is set if only a router still says that the device has it.
	remembered *time.Time
	// own is what of the network's own has it.
	own     apiv1.AddressStretch_Holder
	ownName string

	seen, spokenFor, listed, leased, entered day
	enteredMAC                               string

	asked    day
	asker    ref
	askerMAC string

	// letGo is when somebody said that the device is gone for good.
	letGo time.Time
	// reserved is for what somebody keeps it, and dhcp whether DHCP gives it out.
	reserved *apiv1.Reservation
	dhcp     bool
	// givenAs is what DHCP says to devices that it is: their gateway or a DNS server.
	givenAs apiv1.AddressStretch_Doubt
}

// goneThrough is an eye having gone through a network on a day.
type goneThrough struct {
	on      day
	net     netip.Prefix
	skipped []netip.Prefix
}

func (l goneThrough) covers(ip netip.Addr) bool {
	return l.net.Contains(ip) && !slices.ContainsFunc(l.skipped, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// judge says what's known of an address, without saying which one it is. looks are the newest first.
func judge(ip netip.Addr, s *signsOf, looks []goneThrough, now time.Time, window int) *apiv1.AddressStretch {
	if s == nil {
		s = &signsOf{}
	}
	out := s.judge(ip, looks, now, window)
	out.Reservation = s.reserved
	return out
}

func (s *signsOf) judge(ip netip.Addr, looks []goneThrough, now time.Time, window int) *apiv1.AddressStretch {
	today := dayOf(now)
	recent := today - day(window) //nolint:gosec // days
	gone := s.held && !s.open && s.letGo.After(s.lastHeld)
	about := func(state apiv1.AddressStretch_State) *apiv1.AddressStretch {
		out := &apiv1.AddressStretch{State: state, Who: s.device.named(), Mac: s.mac}
		if s.held {
			out.LastSeenAt, out.RememberedSince = timestamp(&s.lastHeld), timestamp(s.remembered)
		}
		return out
	}
	switch {
	case s.held && (s.open || dayOf(s.lastHeld) >= recent):
		out := about(apiv1.AddressStretch_STATE_IN_USE)
		out.Holder = apiv1.AddressStretch_HOLDER_DEVICE
		return out
	case s.own != 0:
		return &apiv1.AddressStretch{State: apiv1.AddressStretch_STATE_IN_USE, Holder: s.own, Who: &apiv1.Named{Name: s.ownName}}
	case s.seen >= recent:
		return &apiv1.AddressStretch{State: apiv1.AddressStretch_STATE_IN_USE, Holder: apiv1.AddressStretch_HOLDER_SOMEBODY, On: s.seen.String()}
	case s.givenAs != 0:
		return &apiv1.AddressStretch{State: apiv1.AddressStretch_STATE_UNSURE, Doubt: s.givenAs}
	case s.held && !gone:
		return about(apiv1.AddressStretch_STATE_HAD)
	case s.reserved != nil:
		return &apiv1.AddressStretch{State: apiv1.AddressStretch_STATE_RESERVED}
	case s.dhcp:
		return &apiv1.AddressStretch{State: apiv1.AddressStretch_STATE_DHCP}
	}

	unsure := func(why apiv1.AddressStretch_Doubt, on day) *apiv1.AddressStretch {
		return &apiv1.AddressStretch{State: apiv1.AddressStretch_STATE_UNSURE, Doubt: why, On: on.String()}
	}
	// What says most about somebody who may be there comes first.
	switch {
	case s.entered >= recent && s.entered >= s.listed:
		out := unsure(apiv1.AddressStretch_DOUBT_ENTERED, s.entered)
		out.Mac = s.enteredMAC
		return out
	case s.listed >= recent:
		return unsure(apiv1.AddressStretch_DOUBT_LISTED, s.listed)
	case s.leased >= recent:
		return unsure(apiv1.AddressStretch_DOUBT_LEASED, s.leased)
	case s.asked >= recent:
		out := unsure(apiv1.AddressStretch_DOUBT_ASKED_FOR, s.asked)
		out.Who, out.Mac = s.asker.named(), s.askerMAC
		return out
	case s.spokenFor >= recent:
		return unsure(apiv1.AddressStretch_DOUBT_SPOKEN_FOR, s.spokenFor)
	}

	sign := max(s.seen, s.spokenFor, s.listed, s.leased, s.entered, s.asked)
	if gone {
		sign = max(sign, dayOf(s.letGo)-1) // the days from then on count
	}
	var since, last, latest day
	var days, gap uint32
	for _, l := range looks {
		if l.net.Contains(ip) {
			latest = max(latest, l.on)
		}
		if l.on == since || !l.covers(ip) {
			continue
		}
		if last == 0 {
			last = l.on
			since = max(l.on+1, today) // today isn't over
		}
		if l.on <= sign {
			break
		}
		gap = max(gap, uint32(since-l.on-1)) //nolint:gosec // they go back
		since = l.on
		days++
	}
	switch {
	case last < today-1 && latest >= today-1:
		return unsure(apiv1.AddressStretch_DOUBT_LEFT_OUT, last)
	case last < today-1 || days == 0:
		return unsure(apiv1.AddressStretch_DOUBT_NOT_LOOKED_AT, last)
	}
	return &apiv1.AddressStretch{State: apiv1.AddressStretch_STATE_SILENT, Since: since.String(), DaysLooked: days, LongestGap: gap}
}

// listedRange is a range with what's known about its addresses.
type listedRange struct {
	id          string
	site, space ref
	net         netip.Prefix
	signs       map[netip.Addr]*signsOf
	looks       []goneThrough
	history     looksfree.History[goneThrough]
	now         time.Time
	window      int
	reserved    []*apiv1.Reservation
	reach       *apiv1.AllReachable
	free        *looksfree.Range
	dhcpPart    *apiv1.DhcpPart
	// isProxy says which addresses are those of the configured proxies.
	isProxy func(netip.Addr) bool
	// near and nearLists are what listsAt remembers.
	near      netip.Prefix
	nearLists []*looksfree.List
	// dhcpRevision is there also if nobody has said anything.
	dhcpRevision string
	routed       bool
	// special are the parts that an eye left out on some day, or looked at by themselves. quiet caches what's known of an
	// address without a sign of anybody, by all that can make a difference.
	special        []netip.Prefix
	specialByBlock looksfree.History[netip.Prefix]
	quiet          map[quietKey]*apiv1.AddressStretch
	// words caches whether somebody's word about DHCP counts, and verdicts whether such an address looks free, in the same way.
	words    map[quietKey]bool
	verdicts map[quietKey]looksfree.Verdict
}

// quietKey is the network that an address is in (or the zero prefix outside all networks), whether it's the first or the last one there, the
// network of the servers' lists, the special parts, and whether DHCP gives it out.
type quietKey struct {
	net, list   netip.Prefix
	special     [2]netip.Prefix
	edge, given bool
}

// at says what's known of an address.
func (r *listedRange) at(ip netip.Addr) *apiv1.AddressStretch {
	edge := r.edge(ip)
	s := r.signs[ip]
	given := r.givenOut(ip, s)
	if given != (s != nil && s.dhcp) {
		var other signsOf
		if s != nil {
			other = *s
		}
		other.dhcp, s = given, &other
	}
	if r.signs[ip] != nil || edge {
		out := judge(ip, s, r.history.At(ip, r.looks), r.now, r.window)
		r.looksFree(ip, s, out)
		out.NoHost = edge
		return out
	}
	// The same can be said of all quiet addresses in the same single network, and a large range can have tens of thousands.
	key, cacheable := r.quietKey(ip)
	if !cacheable {
		out := judge(ip, s, r.history.At(ip, r.looks), r.now, r.window)
		r.looksFree(ip, s, out)
		return out
	}
	key.given = given
	if r.quiet == nil {
		r.quiet = map[quietKey]*apiv1.AddressStretch{}
	}
	cached := r.quiet[key]
	if cached == nil {
		cached = judge(ip, s, r.history.At(ip, r.looks), r.now, r.window)
		r.looksFree(ip, s, cached)
		r.quiet[key] = cached
	}
	return proto.CloneOf(cached)
}

// quietKey returns what an address without a sign has in common with others: the single real network containing ip (or the zero prefix if
// outside all networks), the single network of a server's list, and the special parts. It's false if there are more of them than that, and
// then it should not share a cache entry.
func (r *listedRange) quietKey(ip netip.Addr) (key quietKey, one bool) {
	n := 0
	for _, p := range r.specialByBlock.At(ip, r.special) {
		if !p.Contains(ip) {
			continue
		}
		if n == len(key.special) {
			return quietKey{}, false
		}
		key.special[n] = p
		n++
	}
	if r.free == nil {
		return key, true
	}
	switch lists := r.listsAt(ip); len(lists) {
	case 0:
	case 1:
		key.list = lists[0].Net
	default:
		return quietKey{}, false
	}
	key.edge = r.edge(ip)
	for _, p := range r.free.Networks {
		p = p.Masked()
		if p.Bits() > 30 || !p.Contains(ip) {
			continue
		}
		if key.net.IsValid() && key.net != p {
			return quietKey{}, false
		}
		key.net = p
	}
	return key, true
}

// edge is whether an address is the first or the last one of a network, which no host has.
func (r *listedRange) edge(ip netip.Addr) bool {
	return r.free != nil && r.free.Edge(ip)
}

// findSpecial finds what wasn't always looked at along with the rest of the range.
func (r *listedRange) findSpecial() {
	seen := make(map[netip.Prefix]bool)
	add := func(p netip.Prefix) {
		if p.Overlaps(r.net) && !seen[p] {
			seen[p] = true
			r.special = append(r.special, p)
		}
	}
	for _, l := range r.looks {
		if l.net.Bits() > r.net.Bits() {
			add(l.net)
		}
		for _, p := range l.skipped {
			add(p)
		}
	}
}

// indexHistory runs after readFree has added any extra prefixes covered by individual eyes.
func (r *listedRange) indexHistory() {
	r.history = looksfree.ByBlock(r.looks, func(l *goneThrough) netip.Prefix { return l.net })
	r.specialByBlock = looksfree.ByBlock(r.special, func(p *netip.Prefix) netip.Prefix { return *p })
}

// blocksOf cuts a network into parts of up to 256 addresses.
func blocksOf(p netip.Prefix) []netip.Prefix {
	if p.Bits() >= 24 {
		return []netip.Prefix{p}
	}
	out := make([]netip.Prefix, 1<<(24-p.Bits()))
	for i := range out {
		out[i] = netip.PrefixFrom(after(p.Addr(), i<<8), 24)
	}
	return out
}

func after(ip netip.Addr, n int) netip.Addr {
	raw := ip.As4()
	binary.BigEndian.PutUint32(raw[:], binary.BigEndian.Uint32(raw[:])+uint32(n)) //nolint:gosec // it's within a range
	return netip.AddrFrom4(raw)
}

func addressesIn(p netip.Prefix) int { return 1 << (32 - p.Bits()) }

// rangeSigns reads whatever says that somebody is at an address of the range, or was. $2 is the address space, $3 and $4 are
// the first and the last address, and $5 is since when something of the network's own counts.
var rangeSigns = `
	WITH held AS (
		SELECT DISTINCT ON (b.ip) b.ip, b.binding_id, b.sources, coalesce(a.new_device_id, b.device_id) AS device_id, b.mac, b.closed_at IS NULL AS open, least(b.last_held, b.closed_at) AS last_held
		FROM bindings b LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = b.device_id
		WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip BETWEEN $3 AND $4 AND b.device_id IS NOT NULL AND (b.closed_at IS NULL OR b.close_reason NOT IN ` + neverHeld + `)
		ORDER BY b.ip, b.closed_at DESC NULLS FIRST, b.opened_at DESC, b.binding_id COLLATE "C"
	), own AS (
		SELECT DISTINCT ON (ip) ip, holder, name FROM (
			SELECT y.ip, 2 AS holder, e.name FROM eye_addresses y JOIN eyes e USING (org_id, eye_id)
				WHERE y.org_id = $1 AND NOT y.containers AND y.ip BETWEEN $3 AND $4
				AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = y.eye_id AND r.address_space_id = $2 AND r.cidr >>= y.ip AND (r.interface IS NULL OR r.interface = y.interface))
			UNION ALL SELECT i.address, 3, i.name FROM infrastructure_devices i WHERE i.org_id = $1 AND i.address_space_id = $2 AND i.address BETWEEN $3 AND $4
			UNION ALL SELECT set_masklen(o.net::inet, 32) + n, 3, i.name FROM router_answers o JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
				CROSS JOIN generate_series(0, 255) n
				WHERE o.org_id = $1 AND o.address_space_id = $2 AND o.how = 'own' AND o.net <<= set_masklen($3::inet, least(24, $6::integer))::cidr AND o.day >= ($5::timestamptz AT TIME ZONE 'UTC')::date AND get_bit(o.hosts, n) = 1
			UNION ALL SELECT v.ip, 4, '' FROM virtual_gateways v WHERE v.org_id = $1 AND v.address_space_id = $2 AND v.ip BETWEEN $3 AND $4 AND v.last_seen >= $5
		) x WHERE ip BETWEEN $3 AND $4 ORDER BY ip, holder
	), asked AS (
		SELECT DISTINCT ON (a.ip) a.ip, a.mac, a.asked_on FROM address_askers a
		WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip BETWEEN $3 AND $4
			AND (SELECT count(*) FROM address_askers o WHERE o.org_id = $1 AND o.address_space_id = $2 AND o.mac = a.mac) < $7
		ORDER BY a.ip, a.asked_on DESC, a.mac
	), sign AS (
		SELECT * FROM address_signs WHERE org_id = $1 AND address_space_id = $2 AND ip BETWEEN $3 AND $4
	)
	SELECT ip, d.device_id IS NOT NULL, coalesce(h.open, false), coalesce(d.device_id, ''), coalesce(` + calledName + `, ''), coalesce(h.mac::text, ''), h.last_held,
		coalesce(o.holder, 0), coalesce(o.name, ''), s.seen_on, s.spoken_for_on, s.listed_on, s.dhcp_on, s.entered_on, coalesce(s.entered_mac::text, ''),
		q.asked_on, coalesce(q.mac::text, ''), coalesce(m.device_id, ''), coalesce(m.name, ''),
		-- Most addresses have no router that lists them, and the rest is slow.
		CASE WHEN h.open AND h.sources @> '[{"method": "snmp_neighbors"}]' THEN (SELECT ` + inventory.Remembered + ` FROM bindings b WHERE b.org_id = $1 AND b.binding_id = h.binding_id) END
	FROM held h FULL JOIN own o USING (ip) FULL JOIN sign s USING (ip) FULL JOIN asked q USING (ip)
	LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = h.device_id AND d.status <> 'merged'
	LEFT JOIN LATERAL (SELECT d.device_id, ` + calledName + ` AS name FROM device_macs k JOIN devices d ON d.org_id = $1 AND d.device_id = k.device_id
		WHERE k.org_id = $1 AND k.mac = q.mac AND k.address_space_id IN ('', $2) ORDER BY k.address_space_id DESC LIMIT 1) m ON true`

func (s *Server) newRange(id string) *listedRange {
	return &listedRange{id: id, signs: map[netip.Addr]*signsOf{}, now: s.now(), window: s.cfg.WindowDays, isProxy: s.cfg.Proxies.has}
}

// readRange reads all that's known about the addresses of a range.
func (s *Server) readRange(ctx context.Context, orgID, id string) (*listedRange, error) {
	r := s.newRange(id)
	return r, pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error { return r.read(ctx, tx, orgID) })
}

func (r *listedRange) read(ctx context.Context, tx pgx.Tx, orgID string) error {
	id, since := r.id, r.now.Add(-time.Duration(r.window)*24*time.Hour)
	err := tx.QueryRow(ctx, `SELECT r.cidr, r.site_id, s.name, r.address_space_id, a.name FROM ranges r JOIN sites s USING (org_id, site_id)
		JOIN address_spaces a ON a.org_id = r.org_id AND a.address_space_id = r.address_space_id WHERE r.org_id = $1 AND r.range_id = $2`, orgID, id).
		Scan(&r.net, &r.site.id, &r.site.name, &r.space.id, &r.space.name)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return refuse(connect.CodeNotFound, "there's no such range")
	case err != nil:
		return fmt.Errorf("reading a range: %w", err)
	case !r.net.Addr().Is4():
		return refuse(connect.CodeInvalidArgument, "an IPv6 range has too many addresses to list them")
	case r.net.Bits() < largestListed:
		return refuse(connect.CodeInvalidArgument, "%s is too large to list its addresses; that works up to a /%d", r.net, largestListed)
	}
	rows, err := tx.Query(ctx, rangeSigns, orgID, r.space.id, r.net.Addr(), lastOf(r.net), since, r.net.Bits(), asksForMany)
	if err != nil {
		return fmt.Errorf("reading who's in a range: %w", err)
	}
	if _, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) { return struct{}{}, r.scan(row) }); err != nil {
		return fmt.Errorf("reading who's in a range: %w", err)
	}
	rows, err = tx.Query(ctx, `SELECT day, cidr, skipped FROM range_days WHERE org_id = $1 AND address_space_id = $2 AND cidr && $3::cidr ORDER BY day DESC, cidr, eye_id, method`, orgID, r.space.id, r.net)
	if err != nil {
		return fmt.Errorf("reading when a range was looked at: %w", err)
	}
	r.looks, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (goneThrough, error) {
		var l goneThrough
		var on time.Time
		err := row.Scan(&on, &l.net, &l.skipped)
		l.on = dayOf(on)
		return l, err
	})
	if err != nil {
		return fmt.Errorf("reading when a range was looked at: %w", err)
	}
	r.findSpecial()
	if err := r.readSaid(ctx, tx, orgID); err != nil {
		return err
	}
	if err := r.readFree(ctx, tx, orgID); err != nil {
		return err
	}
	r.indexHistory()
	if err := r.readLists(ctx, tx, orgID); err != nil {
		return err
	}
	return r.readGivenAs(ctx, tx, orgID)
}

func (r *listedRange) scan(row pgx.CollectableRow) error {
	var ip netip.Addr
	var one signsOf
	var last, seen, spokenFor, listed, leased, entered, asked *time.Time
	if err := row.Scan(&ip, &one.held, &one.open, &one.device.id, &one.device.name, &one.mac, &last, &one.own, &one.ownName, &seen, &spokenFor, &listed, &leased, &entered, &one.enteredMAC,
		&asked, &one.askerMAC, &one.asker.id, &one.asker.name, &one.remembered); err != nil {
		return err
	}
	if last != nil {
		one.lastHeld = *last
	}
	for to, from := range map[*day]*time.Time{&one.seen: seen, &one.spokenFor: spokenFor, &one.listed: listed, &one.leased: leased, &one.entered: entered, &one.asked: asked} {
		if from != nil {
			*to = dayOf(*from)
		}
	}
	r.signs[ip] = &one
	return nil
}

// ListRangeAddresses implements the service.
func (s addressService) ListRangeAddresses(ctx context.Context, req *connect.Request[apiv1.ListRangeAddressesRequest]) (*connect.Response[apiv1.ListRangeAddressesResponse], error) {
	r, err := s.readRange(ctx, caller(ctx).orgID, req.Msg.GetRangeId())
	if err != nil {
		return nil, err
	}
	blocks := blocksOf(r.net)
	chosen := 0
	if text := req.Msg.GetBlock(); text != "" {
		if chosen = slices.IndexFunc(blocks, func(p netip.Prefix) bool { return p.String() == text }); chosen < 0 {
			return nil, refuse(connect.CodeInvalidArgument, "%q isn't a part of this range", brief(text))
		}
	}
	resp := &apiv1.ListRangeAddressesResponse{DhcpPart: r.dhcpPart, DhcpRevision: r.dhcpRevision, DhcpHeard: r.dhcpHeard(), Cidr: r.net.String(), Site: r.site.named(), AddressSpace: r.space.named(), WindowDays: uint32(r.window), Block: blocks[chosen].String()} //nolint:gosec // it's positive
	for i, p := range blocks {
		b := &apiv1.AddressBlock{Cidr: p.String()}
		for n := range addressesIn(p) {
			ip := after(p.Addr(), n)
			one := r.at(ip)
			switch one.GetState() {
			case apiv1.AddressStretch_STATE_IN_USE:
				b.InUse++
			case apiv1.AddressStretch_STATE_HAD:
				b.Had++
			case apiv1.AddressStretch_STATE_UNSURE:
				b.Unsure++
			case apiv1.AddressStretch_STATE_RESERVED:
				b.Reserved++
			case apiv1.AddressStretch_STATE_DHCP:
				b.Dhcp++
			default:
				b.Silent++
			}
			if i == chosen {
				resp.Stretches = lengthened(resp.Stretches, one, ip)
			}
		}
		resp.Blocks = append(resp.Blocks, b)
	}
	missing, left, relied := r.lacking(blocks[chosen])
	resp.Lacks, resp.DaysLeft, resp.AllReachable, resp.ReliedOnReach, resp.Routed = missing, uint32(left), r.reach, relied, r.routed //nolint:gosec // up to 30
	resp.DhcpListed = r.dhcpListed(blocks[chosen])
	return connect.NewResponse(resp), nil
}

// lengthened adds an address to the last stretch if the same can be said about it, or begins another one. A device
// that has several addresses in a row has several.
func lengthened(all []*apiv1.AddressStretch, one *apiv1.AddressStretch, ip netip.Addr) []*apiv1.AddressStretch {
	if n := len(all); n > 0 && one.GetWho().GetId() == "" && one.GetWho().GetName() == "" && one.GetMac() == "" && one.GetHolder() == 0 {
		l := all[n-1]
		if l.GetState() == one.GetState() && l.GetDoubt() == one.GetDoubt() && l.GetHolder() == 0 && l.GetWho().GetId()+l.GetWho().GetName()+l.GetMac() == "" &&
			l.GetReservation().GetReservationId() == one.GetReservation().GetReservationId() && l.GetOn() == one.GetOn() && l.GetSince() == one.GetSince() && l.GetFreeSince() == one.GetFreeSince() && l.GetNoHost() == one.GetNoHost() && l.GetDaysLooked() == one.GetDaysLooked() && l.GetLongestGap() == one.GetLongestGap() {
			l.Last = ip.String()
			return all
		}
	}
	one.First, one.Last = ip.String(), ip.String()
	return append(all, one)
}

const exportAddressesPattern = "GET /api/v1/export/addresses"

// addressColumns are those of the file. New ones go at the end.
var addressColumns = []string{"address", "state", "holder", "reason", "reason_on", "since", "days_looked", "longest_gap_days", "device_id", "name", "mac", "last_seen", "reserved_for", "reserved_by", "looks_free", "free_since", "remembered_since"}

// exportAddresses serves a file with a line for every address of a range.
func (s *Server) exportAddresses(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), exportTime)
	defer cancel()
	began := false
	fail := func(err error) { s.exportFailed(ctx, w, began, err) }
	done, err := s.startExport(ctx)
	if err != nil {
		fail(err)
		return
	}
	defer done()
	all, err := s.readRange(ctx, caller(ctx).orgID, r.FormValue("range_id"))
	if err != nil {
		fail(err)
		return
	}
	if err := s.logExport(ctx, facts{"format": "csv", "per": "address", "range": all.net.String()}); err != nil {
		fail(err)
		return
	}
	s.exportHeaders(w, "text/csv; charset=utf-8", "panoptes-addresses", "csv")
	began = true
	response, out := http.NewResponseController(w), csv.NewWriter(w)
	err = out.Write(addressColumns)
	for n := 0; n < addressesIn(all.net) && err == nil; n++ {
		if n%1024 == 0 {
			// A whole file may take longer than any other answer, but no part of it may.
			if err := response.SetWriteDeadline(time.Now().Add(exportStall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				fail(err)
				return
			}
		}
		ip := after(all.net.Addr(), n)
		err = out.Write(addressRow(ip, all.at(ip)))
	}
	if err == nil {
		out.Flush()
		err = out.Error()
	}
	if err != nil {
		fail(err)
		return
	}
	s.log.InfoContext(ctx, "exported the addresses of a range", "range", all.id, "by", caller(ctx).id)
}

func addressRow(ip netip.Addr, a *apiv1.AddressStretch) []string {
	word := func(name, prefix string) string {
		if name = strings.ToLower(strings.TrimPrefix(name, prefix)); name == "unspecified" {
			return ""
		}
		return name
	}
	count := func(n uint32) string {
		if a.GetState() != apiv1.AddressStretch_STATE_SILENT {
			return ""
		}
		return strconv.Itoa(int(n))
	}
	at := func(t *timestamppb.Timestamp) string {
		if at := timeOf(t); at != nil {
			return when(*at)
		}
		return ""
	}
	return []string{
		ip.String(), word(a.GetState().String(), "STATE_"), word(a.GetHolder().String(), "HOLDER_"), word(a.GetDoubt().String(), "DOUBT_"), a.GetOn(), a.GetSince(),
		count(a.GetDaysLooked()), count(a.GetLongestGap()), a.GetWho().GetId(), harmless(a.GetWho().GetName()), a.GetMac(), at(a.GetLastSeenAt()),
		harmless(a.GetReservation().GetPurpose()), harmless(a.GetReservation().GetBy().GetName()), map[bool]string{true: "true"}[a.GetLooksFree()], a.GetFreeSince(), at(a.GetRememberedSince()),
	}
}
