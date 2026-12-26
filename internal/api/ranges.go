package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

const (
	maxMinutes      = 30 * 24 * 60
	maxPacketRate   = 100_000
	maxPorts        = 32
	maxResolvers    = 8
	maxRangesListed = 100_000
)

// protocols are what an eye can listen for, by the names in the database.
var protocols = []string{"arp", "ndp", "dhcp", "dhcpv6", "mdns", "ssdp", "netbios", "lldp", "cdp"}

// These are the database's own defaults too, for a range that something else adds.

func attachedDefaults() *apiv1.RangeSettings {
	return &apiv1.RangeSettings{ReverseDns: true, Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{
		SweepMinutes: 30, RefreshMinutes: 5, Ipv6ProbeMinutes: 30, NeighborTableMinutes: 5, Listen: slices.Clone(protocols), AskMinutes: 15,
	}}}
}

func routedDefaults() *apiv1.RangeSettings {
	return &apiv1.RangeSettings{ReverseDns: true, Reach: &apiv1.RangeSettings_Routed_{Routed: &apiv1.RangeSettings_Routed{
		SweepMinutes: 30, TcpPorts: []uint32{22, 80, 443, 445, 3389, 8080},
	}}}
}

// interfaceName is what Linux takes, without what would only make trouble.
var interfaceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,14}$`)

// rangeRow is a range as the database has it.
type rangeRow struct {
	planRange
	site                                string
	refresh, ipv6Probe, neighbors, asks time.Duration // 0: never
	listen                              []string
	reverseDNS                          bool
	resolvers                           []netip.Addr
	tcpPorts                            []int32
	portScan                            bool
}

// checkRange checks what can be told from a range's settings alone.
func checkRange(s *apiv1.RangeSettings) (r rangeRow, err error) {
	bad := func(format string, args ...any) (rangeRow, error) {
		return r, refuse(connect.CodeInvalidArgument, format, args...)
	}
	if s.GetEyeId() == "" {
		return bad("a range needs an eye that collects from it")
	}
	r.eye, r.site, r.space, r.reverseDNS = s.GetEyeId(), s.GetSiteId(), s.GetAddressSpaceId(), s.GetReverseDns()
	r.portScan = !s.GetSkipPortScan()
	if r.cidr, err = parseNetwork(s.GetCidr(), false); err != nil {
		return r, err
	}
	if special := neverSwept(r.cidr); special != "" {
		return bad("%s has %s addresses in it, which are never collected from", r.cidr, special)
	}
	if s.GetPacketsPerSecond() > maxPacketRate {
		return bad("a sweep sends at most %d packets a second", maxPacketRate)
	}
	r.rate = int(s.GetPacketsPerSecond())
	for _, text := range s.GetResolvers() {
		a, err := netip.ParseAddr(strings.TrimSpace(text))
		if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return bad("%q isn't the address of a DNS server", text)
		}
		if a = a.Unmap(); !slices.Contains(r.resolvers, a) {
			r.resolvers = append(r.resolvers, a)
		}
	}
	if len(r.resolvers) > maxResolvers {
		return bad("a range can have up to %d DNS servers", maxResolvers)
	}
	every := func(minutes uint32) time.Duration {
		if minutes > maxMinutes {
			err = refuse(connect.CodeInvalidArgument, "the longest interval is %d days", maxMinutes/60/24)
		}
		return time.Duration(minutes) * time.Minute
	}

	switch reach := s.GetReach().(type) {
	case *apiv1.RangeSettings_Attached_:
		a := reach.Attached
		r.attached, r.iface = true, strings.TrimSpace(a.GetInterface())
		if !interfaceName.MatchString(r.iface) {
			return bad("%q isn't the name of a network interface, such as eth0.30", r.iface)
		}
		if r.cidr.Addr().Is4() { // nothing else has ARP
			r.every, r.refresh = every(a.GetSweepMinutes()), every(a.GetRefreshMinutes())
		}
		r.ipv6Probe, r.neighbors, r.asks = every(a.GetIpv6ProbeMinutes()), every(a.GetNeighborTableMinutes()), every(a.GetAskMinutes())
		for _, protocol := range a.GetListen() {
			if !slices.Contains(protocols, protocol) {
				return bad("an eye can't listen for %q, only for %s", protocol, strings.Join(protocols, ", "))
			}
			if !slices.Contains(r.listen, protocol) {
				r.listen = append(r.listen, protocol)
			}
		}
	case *apiv1.RangeSettings_Routed_:
		d := reach.Routed
		if !r.cidr.Addr().Is4() {
			return bad("%s is IPv6, which can't be swept; a routed range is always IPv4", r.cidr)
		}
		if r.anchor, err = netip.ParseAddr(strings.TrimSpace(d.GetAnchor())); err != nil || !r.anchor.Is4() {
			return bad("a routed range needs an anchor: the IPv4 address of its gateway, or of another host that always answers")
		}
		r.every = every(d.GetSweepMinutes())
		for _, port := range d.GetTcpPorts() {
			if port < 1 || port > 65535 {
				return bad("%d isn't a TCP port", port)
			}
			if !slices.Contains(r.tcpPorts, int32(port)) { //nolint:gosec // checked above
				r.tcpPorts = append(r.tcpPorts, int32(port)) //nolint:gosec // checked above
			}
		}
		if r.ports = len(r.tcpPorts); r.ports > maxPorts {
			return bad("a range can be tried on up to %d ports", maxPorts)
		}
	default:
		return bad("a range is either attached or routed")
	}
	return r, err
}

// place checks a range against everything else, and fills in what was left out. A range that can't be swept as often as somebody
// wants is swept as often as the eye can, and that's what is saved and shown. It returns how
// many packets a second the eye sends to all of its routed ranges.
func (r *rangeRow) place(ctx context.Context, tx pgx.Tx, orgID string) (eyeRate int, err error) {
	p, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return 0, err
	}
	eye, ok := p.eyes[r.eye]
	if !ok {
		return 0, errNoSuchEye
	}
	if r.site == "" {
		if err := tx.QueryRow(ctx, `SELECT site_id FROM eyes WHERE org_id = $1 AND eye_id = $2`, orgID, r.eye).Scan(&r.site); err != nil {
			return 0, fmt.Errorf("looking up an eye's site: %w", err)
		}
	}
	site, err := getSite(ctx, tx, orgID, r.site)
	if err != nil {
		return 0, err
	}
	switch {
	case r.space == "" && r.attached:
		r.space = site.GetAddressSpace().GetId()
	case r.space == "":
		r.space = eye.Routed
	}
	space, err := getSpace(ctx, tx, orgID, r.space)
	if err != nil {
		return 0, err
	}
	if !r.attached && r.space != eye.Routed {
		return 0, refuse(connect.CodeInvalidArgument, "%s has its routed ranges in another address space than %s; its host has one routing table, so they're all in one", eye.Name, space.GetName())
	}
	if !r.attached {
		var excluded bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM exclusions WHERE org_id = $1 AND (address_space_id IS NULL OR address_space_id = $2) AND cidr >>= $3::inet)`,
			orgID, r.space, r.anchor).Scan(&excluded); err != nil {
			return 0, fmt.Errorf("looking for exclusions: %w", err)
		}
		if excluded {
			return 0, refuse(connect.CodeInvalidArgument, "the anchor %s is excluded, so the range couldn't be swept", r.anchor)
		}
	}
	r.every = p.asOften(r.planRange)
	return eye.Rate, p.fits(r.planRange)
}

// orNull is how an interval of 0 is stored.
func orNull(d time.Duration) *time.Duration {
	if d == 0 {
		return nil
	}
	return &d
}

// values are the columns that rangeColumns names.
func (r *rangeRow) values() []any {
	kind, iface, anchor := "attached", &r.iface, (*netip.Addr)(nil)
	if !r.attached {
		kind, iface, anchor = "routed", nil, &r.anchor
	}
	var rate *int
	if r.rate > 0 {
		rate = &r.rate
	}
	return []any{
		r.site, r.space, r.eye, kind, r.cidr, iface, anchor,
		orNull(r.every), orNull(r.refresh), orNull(r.ipv6Probe), orNull(r.neighbors), append([]string{}, r.listen...), orNull(r.asks),
		r.reverseDNS, append([]netip.Addr{}, r.resolvers...), append([]int32{}, r.tcpPorts...), rate, r.portScan,
	}
}

const rangeColumns = `site_id, address_space_id, eye_id, kind, cidr, interface, anchor,
	sweep_every, arp_refresh_every, ipv6_probe_every, neighbor_table_every, listen, ask_every, reverse_dns, resolvers, tcp_ports, packets_per_second, port_scan`

// listRanges returns one range, or all of them if id is empty.
func (s *Server) listRanges(ctx context.Context, q db.Querier, orgID, id string, now time.Time) ([]*apiv1.Range, error) {
	scans, err := s.loadScanning(ctx, q, orgID, now)
	if err != nil {
		return nil, err
	}
	minutes := func(column string) string {
		return `coalesce(extract(epoch FROM r.` + column + `) / 60, 0)::int`
	}
	rows, err := q.Query(ctx, `
		SELECT r.range_id, r.created_at, r.site_id, s.name, r.address_space_id, a.name, r.eye_id, e.name, e.routed_packets_per_second,
			r.kind = 'attached', r.cidr, coalesce(r.interface, ''), r.anchor,
			`+minutes(`sweep_every`)+`, `+minutes(`arp_refresh_every`)+`, `+minutes(`ipv6_probe_every`)+`, `+minutes(`neighbor_table_every`)+`, `+minutes(`ask_every`)+`,
			r.listen, r.reverse_dns, r.resolvers, r.tcp_ports, coalesce(r.packets_per_second, 0), NOT r.port_scan,
			c.last_completed_at, coalesce(c.last_ok, false), coalesce(c.last_error, ''), c.last_ok_completed_at, coalesce(c.blanket_responder, false)
		FROM ranges r
		JOIN sites s ON s.org_id = r.org_id AND s.site_id = r.site_id
		JOIN address_spaces a ON a.org_id = r.org_id AND a.address_space_id = r.address_space_id
		JOIN eyes e ON e.org_id = r.org_id AND e.eye_id = r.eye_id
		LEFT JOIN collection_coverage c ON c.org_id = r.org_id AND c.eye_id = r.eye_id AND c.target_kind = 'range' AND c.target = r.range_id
			AND c.method = CASE r.kind WHEN 'attached' THEN 'arp_sweep' ELSE 'ip_sweep' END
		WHERE r.org_id = $1 AND ($2 = '' OR r.range_id = $2) ORDER BY r.cidr, lower(e.name), r.range_id LIMIT $3`, orgID, id, maxRangesListed)
	if err != nil {
		return nil, fmt.Errorf("listing ranges: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Range, error) {
		set := &apiv1.RangeSettings{}
		r := &apiv1.Range{Settings: set, Site: &apiv1.Named{}, AddressSpace: &apiv1.Named{}, Eye: &apiv1.Named{}}
		var created time.Time
		var p planRange
		var eyeRate int
		var anchor *netip.Addr
		var sweep, refresh, probe, neighbors, ask uint32
		var listen []string
		var resolvers []netip.Addr
		var ports []uint32
		var last, lastOK *time.Time
		sweeps := &apiv1.Range_Sweep{}
		if err := row.Scan(&r.RangeId, &created, &r.Site.Id, &r.Site.Name, &r.AddressSpace.Id, &r.AddressSpace.Name, &r.Eye.Id, &r.Eye.Name, &eyeRate,
			&p.attached, &p.cidr, &p.iface, &anchor, &sweep, &refresh, &probe, &neighbors, &ask,
			&listen, &set.ReverseDns, &resolvers, &ports, &set.PacketsPerSecond, &set.SkipPortScan,
			&last, &sweeps.Ok, &sweeps.Problem, &lastOK, &sweeps.BlanketResponder); err != nil {
			return nil, err
		}
		r.CreatedAt = timestamp(&created)
		set.EyeId, set.SiteId, set.AddressSpaceId, set.Cidr = r.GetEye().GetId(), r.GetSite().GetId(), r.GetAddressSpace().GetId(), p.cidr.String()
		for _, a := range resolvers {
			set.Resolvers = append(set.Resolvers, a.String())
		}
		if p.attached {
			set.Reach = &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{
				Interface: p.iface, SweepMinutes: sweep, RefreshMinutes: refresh, Ipv6ProbeMinutes: probe, NeighborTableMinutes: neighbors, Listen: listen, AskMinutes: ask,
			}}
		} else {
			set.Reach = &apiv1.RangeSettings_Routed_{Routed: &apiv1.RangeSettings_Routed{Anchor: anchor.String(), SweepMinutes: sweep, TcpPorts: ports}}
		}
		p.every, p.ports, p.rate = time.Duration(sweep)*time.Minute, len(ports), int(set.GetPacketsPerSecond())
		r.SweepSeconds = uint32(p.load(eyeRate).takes.Seconds()) //nolint:gosec // it's capped far below
		r.PortScan, r.EyeGuard = scans.of(r.GetAddressSpace().GetId(), r.GetSite().GetId(), p.cidr, set.GetSkipPortScan()), scans.eyeChange(r.GetEye().GetId(), p.iface)
		if last != nil {
			sweeps.FinishedAt, sweeps.LastOkAt = timestamp(last), timestamp(lastOK)
			r.LastSweep = sweeps
		}
		r.Revision = revisionOf(set)
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing ranges: %w", err)
	}
	return list, nil
}

func (s *Server) getRange(ctx context.Context, q db.Querier, orgID, id string, now time.Time) (*apiv1.Range, error) {
	return only(id, refuse(connect.CodeNotFound, "there's no such range"), func() ([]*apiv1.Range, error) { return s.listRanges(ctx, q, orgID, id, now) })
}

// mayEndContests is for whatever changes who looks at some ranges, and from where. While several have the address of a
// device that's read, its login may be kept back. That's over once nobody sweeps the address any more, or once three
// sweeps have found only one of them, which those of another network would. Then the login goes out again, to whoever
// answers.
//
// gone is an eye that won't read anything any more, or "".
func (s *Server) mayEndContests(ctx context.Context, tx pgx.Tx, orgID, gone string, ranges ...planRange) error {
	ends := false
	for _, r := range ranges {
		if !r.attached || ends {
			continue // only a network that an eye is in is swept by ARP
		}
		var err error
		if ends, err = mayuse.ContestedIn(ctx, tx, orgID, r.space, r.cidr, gone); err != nil {
			return err
		}
	}
	return s.asksIf(ctx, ends, settlingAddress)
}

// dropsV2CGuard reports whether deleting or changing range was (into is, or nil when deleted)
// removes attached IPv4 coverage from any polled SNMPv2c switch — either removing all attached
// coverage in its address space or removing its polling eye's attached coverage.
func (s *Server) dropsV2CGuard(ctx context.Context, tx pgx.Tx, orgID string, was planRange, is *planRange) (bool, error) {
	if !was.attached {
		return false, nil
	}
	if is != nil && is.attached && is.eye == was.eye && is.space == was.space && is.cidr == was.cidr {
		return false, nil
	}
	var newEye, newSpace string
	var newCIDR any
	if is != nil && is.attached {
		newEye, newSpace, newCIDR = is.eye, is.space, is.cidr
	}
	var drops bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM infrastructure_devices d
		JOIN infrastructure_snmp sn USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND d.out_of_service_at IS NULL
			AND (`+mayuse.VersionInUse("sn")+`) <> 'v3' AND family(d.address) = 4
			AND d.address_space_id = $2 AND d.address <<= $3::cidr
			AND (
				(NOT ($6::cidr IS NOT NULL AND d.address_space_id = $5 AND d.address <<= $6::cidr)
					AND NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.range_id <> $4
						AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address))
				OR
				(d.poller_eye_id = $7
					AND NOT ($6::cidr IS NOT NULL AND $8 = d.poller_eye_id AND d.address_space_id = $5 AND d.address <<= $6::cidr)
					AND NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.range_id <> $4
						AND r.eye_id = d.poller_eye_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address))
			)
	)`, orgID, was.space, was.cidr, was.id, newSpace, newCIDR, was.eye, newEye).Scan(&drops); err != nil {
		return false, fmt.Errorf("looking for v2c devices guarded by range %s: %w", was.cidr, err)
	}
	return drops, nil
}

// rangeAsIs returns what the plan has about a range.
func rangeAsIs(ctx context.Context, tx pgx.Tx, orgID, id string) (planRange, error) {
	p, err := loadPlan(ctx, tx, orgID)
	if err != nil {
		return planRange{}, err
	}
	for _, r := range p.ranges {
		if r.id == id {
			return r, nil
		}
	}
	return planRange{}, refuse(connect.CodeNotFound, "there's no such range")
}

// CreateRange implements the service.
func (s settingsService) CreateRange(ctx context.Context, req *connect.Request[apiv1.CreateRangeRequest]) (*connect.Response[apiv1.CreateRangeResponse], error) {
	who := caller(ctx)
	r, err := checkRange(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	r.id = db.NewID()
	resp, entered := &apiv1.CreateRangeResponse{}, r
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		r = entered // place fills in its site and address space, and does so anew each time that this is tried
		if _, err := r.place(ctx, tx, who.orgID); err != nil {
			return err
		}
		if err := s.mayEndContests(ctx, tx, who.orgID, "", r.planRange); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ranges (org_id, range_id, `+rangeColumns+`)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
			append([]any{who.orgID, r.id}, r.values()...)...); err != nil {
			return fmt.Errorf("creating a range: %w", err)
		}
		if err := stillRead(ctx, tx, who.orgID); err != nil {
			return err
		}
		if err := s.tellEyes(ctx, tx, who.orgID, r.eye); err != nil {
			return err
		}
		if resp.Range, err = s.getRange(ctx, tx, who.orgID, r.id, s.now()); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"range.created", r.id, resp.GetRange().GetSettings().GetCidr(), compare(nil, rangeFacts(resp.GetRange()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created a range", "range", r.id, "eye", r.eye, "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateRange implements the service.
func (s settingsService) UpdateRange(ctx context.Context, req *connect.Request[apiv1.UpdateRangeRequest]) (*connect.Response[apiv1.UpdateRangeResponse], error) {
	who := caller(ctx)
	r, err := checkRange(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	r.id = req.Msg.GetRangeId()
	resp, entered := &apiv1.UpdateRangeResponse{}, r
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		r = entered // as in CreateRange
		old, err := s.getRange(ctx, tx, who.orgID, r.id, s.now())
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if _, err := r.place(ctx, tx, who.orgID); err != nil {
			return err
		}
		was, err := rangeAsIs(ctx, tx, who.orgID, r.id)
		if err != nil {
			return err
		}
		is := r.planRange
		dropsGuard, err := s.dropsV2CGuard(ctx, tx, who.orgID, was, &is)
		if err != nil {
			return err
		}
		switch {
		case dropsGuard:
			err = s.asksIf(ctx, true, sendingLogin)
		case is.eye == was.eye && is.iface == was.iface && is.space == was.space && is.cidr == was.cidr && is.attached == was.attached && (is.every > 0) == (was.every > 0):
			err = s.asksIf(ctx, false, "") // the same addresses are asked from the same place
		default:
			err = s.mayEndContests(ctx, tx, who.orgID, "", was, is)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ranges SET (`+rangeColumns+`) = ($3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
			WHERE org_id = $1 AND range_id = $2`, append([]any{who.orgID, r.id}, r.values()...)...); err != nil {
			return fmt.Errorf("changing a range: %w", err)
		}
		if is.eye != was.eye || is.iface != was.iface || is.space != was.space || is.cidr != was.cidr || is.attached != was.attached || (is.every > 0) != (was.every > 0) {
			if _, err := tx.Exec(ctx, `UPDATE arp_coverage SET ended_silent = false WHERE org_id = $1 AND range_id = $2 AND ended_silent`, who.orgID, r.id); err != nil {
				return fmt.Errorf("clearing silent coverage mark: %w", err)
			}
		}
		if err := stillRead(ctx, tx, who.orgID); err != nil {
			return err
		}
		// If it moved from one eye to another, both have to know.
		if err := s.tellEyes(ctx, tx, who.orgID, old.GetEye().GetId(), r.eye); err != nil {
			return err
		}
		if resp.Range, err = s.getRange(ctx, tx, who.orgID, r.id, s.now()); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "range.changed", r.id, old.GetSettings().GetCidr(), rangeFacts(old), rangeFacts(resp.GetRange()))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a range", "range", r.id, "eye", r.eye, "by", who.id)
	return connect.NewResponse(resp), nil
}

// errChecked ends the transaction of a check, so that nothing in it lasts.
var errChecked = errors.New("only checked")

// CheckRange implements the service.
func (s settingsService) CheckRange(ctx context.Context, req *connect.Request[apiv1.CheckRangeRequest]) (*connect.Response[apiv1.CheckRangeResponse], error) {
	orgID := caller(ctx).orgID
	r, err := checkRange(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CheckRangeResponse{}
	entered := r
	err = s.change(ctx, orgID, func(tx pgx.Tx) error {
		r = entered // as in CreateRange
		if r.id = req.Msg.GetRangeId(); r.id != "" {
			if _, err := s.getRange(ctx, tx, orgID, r.id, s.now()); err != nil {
				return err
			}
		}
		rate, err := r.place(ctx, tx, orgID)
		if err != nil {
			return err
		}
		resp.SweepSeconds = uint32(r.load(rate).takes.Seconds()) //nolint:gosec // it's capped far below
		scans, err := s.loadScanning(ctx, tx, orgID, s.now())
		if err != nil {
			return err
		}
		// What it's set to now doesn't matter, but what the same network at another eye is set to does.
		scans.off = nil
		var elsewhere bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ranges WHERE org_id = $1 AND address_space_id = $2 AND cidr = $3 AND NOT port_scan AND range_id <> $4)`,
			orgID, r.space, r.cidr, r.id).Scan(&elsewhere); err != nil {
			return fmt.Errorf("looking for the same range at another eye: %w", err)
		}
		resp.PortScan, resp.EyeGuard = scans.of(r.space, req.Msg.GetSettings().GetSiteId(), r.cidr, elsewhere || !r.portScan), scans.eyeChange(r.eye, r.iface)
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT v.cidr::text FROM visitor_networks v WHERE v.org_id = $1 AND v.address_space_id = $2 AND v.cidr >>= $3 AND v.removed_at IS NULL LIMIT 1), '')`,
			orgID, r.space, r.cidr).Scan(&resp.VisitorNetwork); err != nil {
			return fmt.Errorf("looking for a network for visitors: %w", err)
		}
		return errChecked
	})
	if !errors.Is(err, errChecked) {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// DeleteRange implements the service.
func (s settingsService) DeleteRange(ctx context.Context, req *connect.Request[apiv1.DeleteRangeRequest]) (*connect.Response[apiv1.DeleteRangeResponse], error) {
	who, id := caller(ctx), req.Msg.GetRangeId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getRange(ctx, tx, who.orgID, id, s.now())
		if err != nil {
			return err
		}
		was, err := rangeAsIs(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		dropsGuard, err := s.dropsV2CGuard(ctx, tx, who.orgID, was, nil)
		if err != nil {
			return err
		}
		if dropsGuard {
			err = s.asksIf(ctx, true, sendingLogin)
		} else {
			err = s.mayEndContests(ctx, tx, who.orgID, "", was)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM ranges WHERE org_id = $1 AND range_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting a range: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE arp_coverage SET ended_silent = false WHERE org_id = $1 AND range_id = $2 AND ended_silent`, who.orgID, id); err != nil {
			return fmt.Errorf("clearing silent coverage mark: %w", err)
		}
		if err := s.record(ctx, tx, logged{"range.deleted", id, old.GetSettings().GetCidr(), compare(rangeFacts(old), nil)}); err != nil {
			return err
		}
		if err := stillRead(ctx, tx, who.orgID); err != nil {
			return err
		}
		return s.tellEyes(ctx, tx, who.orgID, old.GetEye().GetId())
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted a range", "range", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteRangeResponse{}), nil
}
