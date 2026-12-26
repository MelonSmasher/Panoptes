package api

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// The routers that are polled know every network of the organization, and people shouldn't have to look those up.
// So the networks that no range has are offered as ranges. Nothing is added by itself. What a router says isn't
// proof of anything: a person decides, and whatever could be a mistake isn't chosen for them.

const (
	maxOffers = 100
	// The widest and the smallest network that are offered, and those that are chosen already. A small one is
	// often the way to somebody else, such as a partner, and a wide one is a lot of addresses to send to.
	widestOffer, widestTicked     = 16, 22
	smallestOffer, smallestTicked = 29, 27
)

// routerNet is a network that a polled device has an address in.
type routerNet struct {
	device, name, site, space, poller string
	ip                                netip.Addr
	net                               netip.Prefix
	index                             int64
	iface, alias                      string
	kind                              int64 // an IANAifType number
	down                              bool
	mac                               string
	vlan                              int
	vlanName                          string
}

// defaultRoute is a way out of a device's own networks.
type defaultRoute struct {
	index int64
	hop   netip.Addr // unspecified if it isn't known
	// old means that the device has another one by now. The numbers of its interfaces can have changed since.
	old bool
}

type deviceSpace struct{ device, space string }

// offerEye is an eye that could collect in an offered network.
type offerEye struct {
	planEye
	// home is the address space of its site, where its attached ranges are.
	home     string
	legs     []*eyev1.HostAddress
	gateways []*eyev1.DefaultGateway
	// met are the routers' addresses where it has seen the MAC address that the router has there.
	met map[spaceAddress]bool
}

// offering is all that the offers are made from.
type offering struct {
	nets       []routerNet
	routes     map[deviceSpace][]defaultRoute
	polled     map[spaceAddress]string // whose address it is
	public     map[string]bool         // "device index" of interfaces with an address on the internet that isn't owned
	eyes       []offerEye
	plan       *plan
	exclusions []leftAlone
	unwanted   map[spaceNet]time.Time // what somebody has said no to, and when
}

// offer is a range that somebody could add.
type offer struct {
	routerNet
	eye      offerEye
	attached bool
	leg      string // the interface of the eye's host, if it's attached
	doubts   []apiv1.RangeOffer_Doubt
}

// met reports whether the eye is on the same network for certain.
func (o *offer) met() bool {
	return o.attached && !slices.Contains(o.doubts, apiv1.RangeOffer_DOUBT_SAME_NETWORK)
}

func (o *offer) doubt(d apiv1.RangeOffer_Doubt) {
	if !slices.Contains(o.doubts, d) {
		o.doubts = append(o.doubts, d)
	}
}

// uplink is what people call an interface that leads to their provider.
var uplink = regexp.MustCompile(`(?i)(^|[^a-z])(wan|isp|internet|uplink|pppoe?|provider|dsl|vdsl|cable|fib(er|re)|starlink|lte|5g|modem)([^a-z]|$)`)

// trailing is the number at the end of an interface's name, which is mostly its VLAN: eth1.30, br30, Vlan30.
var trailing = regexp.MustCompile(`(?i)(?:\.|^vlan-?|^br|^bridge|^irb\.|^ve)(\d{1,4})$`)

// notANetwork are kinds of interfaces that no devices are behind: PPP, loopback, and tunnels.
var notANetwork = []int64{23, 24, 131, 150}

// provider reports whether a device reaches the internet through a network, and whether that's known.
func (in *offering) provider(n routerNet) (side, known bool) {
	routes := in.routes[deviceSpace{n.device, n.space}]
	for _, r := range routes {
		if owner := in.polled[spaceAddress{n.space, r.hop}]; owner != "" && owner != n.device {
			continue // it's another router of the organization's own
		}
		if r.index != 0 && r.index == n.index && !r.old || !r.hop.IsUnspecified() && n.net.Contains(r.hop) {
			return true, true
		}
	}
	return false, len(routes) > 0
}

// offers works out which ranges to offer. providers are the networks left out because they lead to the provider.
func (in *offering) offers() (list []*offer, providers []routerNet) {
	type key struct {
		space string
		net   netip.Prefix
	}
	best, told := map[key]*offer{}, map[key]bool{}
	nets := slices.Clone(in.nets)
	slices.SortStableFunc(nets, func(a, b routerNet) int {
		return cmp.Or(a.net.Compare(b.net), cmp.Compare(a.space, b.space), cmp.Compare(a.name, b.name), a.ip.Compare(b.ip))
	})
	// If one router's provider is behind a network, it isn't offered because of another one either.
	outside := map[key]bool{}
	size := map[string]int{} // how many networks a device is in
	for _, n := range nets {
		size[n.device]++
		if side, _ := in.provider(n); side || in.public[n.device+" "+strconv.FormatInt(n.index, 10)] {
			outside[key{n.space, n.net}] = true
		}
	}
	for _, n := range nets {
		k := key{n.space, n.net}
		switch {
		case !n.net.Addr().Is4(), n.net.Bits() < widestOffer, n.net.Bits() > smallestOffer, n.down, slices.Contains(notANetwork, n.kind):
			continue
		case !within(n.net, append(slices.DeleteFunc(slices.Clone(notInternet), func(p netip.Prefix) bool { return p == shared }), in.plan.owned...)):
			continue
		case slices.ContainsFunc(in.plan.ranges, func(r planRange) bool { return r.space == n.space && r.cidr.Overlaps(n.net) }):
			continue // somebody looks there already, or fits would refuse it
		case slices.ContainsFunc(in.exclusions, func(x leftAlone) bool {
			return (x.space == nil || *x.space == n.space) && x.cidr.Bits() <= n.net.Bits() && x.cidr.Overlaps(n.net)
		}):
			continue
		case outside[k]:
			if !told[k] {
				providers = append(providers, n)
			}
			told[k] = true
			continue
		}
		o := in.choose(n)
		if o == nil {
			continue // another router may be read by an eye that can
		}
		in.judge(o)
		if in.with(in.plan, o) == nil {
			continue
		}
		// Switches and access points have an address in a network too. The one that's in the most is the router,
		// unless only another one is known to be what the eye has met.
		if was := best[k]; was == nil {
			best[k] = o
			list = append(list, o)
		} else if a, b := o.met(), was.met(); a && !b || a == b && size[o.device] > size[was.device] {
			*was = *o
		}
	}
	// Each may do by itself, and all together be more than an eye can sweep.
	all := in.plan
	for _, o := range list {
		if _, no := in.unwanted[spaceNet{o.space, o.net}]; no || len(o.doubts) > 0 {
			continue // it isn't chosen, so it takes no room from the others
		}
		if next := in.with(all, o); next != nil {
			all = next
		} else {
			o.doubt(apiv1.RangeOffer_DOUBT_TOO_MUCH)
		}
	}
	return list[:min(len(list), maxOffers)], providers
}

// choose finds the eye for a network. An eye whose host is on it comes first, because ARP finds what a firewall
// hides. But the same addresses can be in use at another place: it only counts as the same network if the eye has
// met the router there. Otherwise it's the eye that reads the router.
func (in *offering) choose(n routerNet) *offer {
	var maybe, routed *offer
	for _, e := range in.eyes {
		if e.home == n.space {
			for _, leg := range e.legs {
				ip, ok := netip.AddrFromSlice(leg.GetIp())
				if p := netip.PrefixFrom(ip.Unmap(), int(min(leg.GetPrefixLength(), 128))); !ok || !leg.GetUp() || leg.GetContainers() || p.Masked() != n.net || ip.Unmap() == n.ip {
					continue
				}
				o := &offer{routerNet: n, eye: e, attached: true, leg: leg.GetInterface()}
				if e.sees(n) {
					return o
				}
				if maybe == nil || e.ID == n.poller {
					maybe = o
				}
			}
		}
		if e.ID == n.poller && e.Routed == n.space {
			routed = &offer{routerNet: n, eye: e}
		}
	}
	if maybe != nil {
		maybe.doubt(apiv1.RangeOffer_DOUBT_SAME_NETWORK)
		return maybe
	}
	return routed
}

// sees reports whether the eye has met the router at its address there.
func (e *offerEye) sees(n routerNet) bool {
	return n.mac != "" && (e.met[spaceAddress{n.space, n.ip}] || slices.ContainsFunc(e.gateways, func(g *eyev1.DefaultGateway) bool {
		ip, ok := netip.AddrFromSlice(g.GetIp())
		return ok && ip.Unmap() == n.ip && net.HardwareAddr(g.GetMac()).String() == n.mac
	}))
}

// judge finds what speaks against choosing an offer without having thought about it.
func (in *offering) judge(o *offer) {
	if _, known := in.provider(o.routerNet); !known {
		o.doubt(apiv1.RangeOffer_DOUBT_PROVIDER)
	}
	if uplink.MatchString(o.iface) || uplink.MatchString(o.alias) || uplink.MatchString(o.vlanName) {
		o.doubt(apiv1.RangeOffer_DOUBT_PROVIDER)
	}
	if o.net.Bits() < widestTicked || o.net.Bits() > smallestTicked {
		o.doubt(apiv1.RangeOffer_DOUBT_SIZE)
	}
	if slices.ContainsFunc(in.exclusions, func(x leftAlone) bool { return (x.space == nil || *x.space == o.space) && x.cidr.Overlaps(o.net) }) {
		o.doubt(apiv1.RangeOffer_DOUBT_EXCLUSION)
	}
	for _, leg := range o.eye.legs {
		ip, ok := netip.AddrFromSlice(leg.GetIp())
		if p := netip.PrefixFrom(ip.Unmap(), int(min(leg.GetPrefixLength(), 128))); ok && p.IsValid() && !p.IsSingleIP() && p.Overlaps(o.net) && (!o.attached || leg.GetInterface() != o.leg) {
			o.doubt(apiv1.RangeOffer_DOUBT_HOST) // its own host has these addresses somewhere else
		}
	}
}

// settings are what adding an offer would send. It's all there, so that nothing else can be added than what was shown.
func (o *offer) settings() *apiv1.RangeSettings {
	s := routedDefaults()
	if o.attached {
		s = attachedDefaults()
		s.GetAttached().Interface = o.leg
	} else {
		s.GetRouted().Anchor = o.ip.String()
		s.SiteId = o.site
	}
	s.EyeId, s.AddressSpaceId, s.Cidr = o.eye.ID, o.space, o.net.String()
	return s
}

// with returns a plan with an offer in it, or nil if it doesn't fit, or couldn't be added for another reason.
func (in *offering) with(p *plan, o *offer) *plan {
	r, err := checkRange(o.settings())
	if err != nil {
		return nil
	}
	if !o.attached && slices.ContainsFunc(in.exclusions, func(x leftAlone) bool { return (x.space == nil || *x.space == o.space) && x.cidr.Contains(o.ip) }) {
		return nil // its anchor is excluded
	}
	r.id = "offer " + o.space + " " + o.net.String()
	next := &plan{eyes: p.eyes, ranges: slices.Clone(p.ranges), owned: p.owned}
	if next.fits(r.planRange) != nil {
		return nil
	}
	return next
}

// ---------------------------------------------------------------- where it all comes from

func loadOffering(ctx context.Context, tx pgx.Tx, orgID string) (*offering, error) {
	in := &offering{routes: map[deviceSpace][]defaultRoute{}, polled: map[spaceAddress]string{}, public: map[string]bool{}, unwanted: map[spaceNet]time.Time{}}
	fail := func(err error) (*offering, error) {
		return nil, fmt.Errorf("reading what routers know of networks: %w", err)
	}
	var err error
	if in.plan, err = loadPlan(ctx, tx, orgID); err != nil {
		return nil, err
	}
	names := map[string]map[int]string{}
	rows, _ := tx.Query(ctx, `SELECT infrastructure_device_id, vlan, name FROM infrastructure_vlans WHERE org_id = $1 AND name <> ''`, orgID)
	var device, name, space string
	var vlan int
	if _, err := pgx.ForEachRow(rows, []any{&device, &vlan, &name}, func() error {
		if names[device] == nil {
			names[device] = map[int]string{}
		}
		names[device][vlan] = name
		return nil
	}); err != nil {
		return fail(err)
	}
	rows, _ = tx.Query(ctx, `
		SELECT a.infrastructure_device_id, d.name, d.site_id, a.address_space_id, coalesce(d.poller_eye_id, ''), a.ip, coalesce(a.prefix_length, 32), a.if_index,
			coalesce(i.name, ''), coalesce(i.alias, ''), coalesce(i.if_type, 0), coalesce(i.admin_status = 'down' OR i.oper_status NOT IN ('', 'up', 'unknown', 'dormant'), false), coalesce(i.mac::text, '')
		FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		LEFT JOIN infrastructure_interfaces i ON i.org_id = a.org_id AND i.infrastructure_device_id = a.infrastructure_device_id AND i.if_index = a.if_index
		WHERE a.org_id = $1 AND family(a.ip) = 4`, orgID)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n routerNet, err error) {
		var bits int
		err = row.Scan(&n.device, &n.name, &n.site, &n.space, &n.poller, &n.ip, &bits, &n.index, &n.iface, &n.alias, &n.kind, &n.down, &n.mac)
		n.net = netip.PrefixFrom(n.ip, bits).Masked()
		if m := trailing.FindStringSubmatch(n.iface); m != nil {
			if v, err := strconv.Atoi(m[1]); err == nil && v > 0 && v < 4095 {
				n.vlan, n.vlanName = v, names[n.device][v]
			}
		}
		return n, err
	})
	if err != nil {
		return fail(err)
	}
	for _, n := range all {
		in.polled[spaceAddress{n.space, n.ip}] = n.device
		if !within(netip.PrefixFrom(n.ip, 32), append(slices.Clone(notInternet), in.plan.owned...)) && !n.ip.IsLoopback() && !n.ip.IsLinkLocalUnicast() {
			in.public[n.device+" "+strconv.FormatInt(n.index, 10)] = true
		}
	}
	in.nets = all
	rows, _ = tx.Query(ctx, `SELECT infrastructure_device_id, address_space_id, if_index, next_hop,
			last_seen < max(last_seen) OVER (PARTITION BY infrastructure_device_id, address_space_id) - interval '2 days'
		FROM infrastructure_default_routes WHERE org_id = $1`, orgID)
	var r defaultRoute
	if _, err := pgx.ForEachRow(rows, []any{&device, &space, &r.index, &r.hop, &r.old}, func() error {
		k := deviceSpace{device, space}
		in.routes[k] = append(in.routes[k], r)
		return nil
	}); err != nil {
		return fail(err)
	}
	rows, _ = tx.Query(ctx, `SELECT address_space_id, cidr FROM exclusions WHERE org_id = $1`, orgID)
	if in.exclusions, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (x leftAlone, err error) { return x, row.Scan(&x.space, &x.cidr) }); err != nil {
		return fail(err)
	}
	rows, _ = tx.Query(ctx, `SELECT address_space_id, cidr, dismissed_at FROM range_offer_dismissals WHERE org_id = $1`, orgID)
	var no spaceNet
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&no.space, &no.net, &at}, func() error { in.unwanted[no] = at; return nil }); err != nil {
		return fail(err)
	}
	return in, in.loadEyes(ctx, tx, orgID)
}

// loadEyes reads the eyes that somebody has let in, and what each knows of its own networks.
func (in *offering) loadEyes(ctx context.Context, tx pgx.Tx, orgID string) error {
	fail := func(err error) error { return fmt.Errorf("reading what eyes know of networks: %w", err) }
	rows, _ := tx.Query(ctx, `
		SELECT e.eye_id, s.address_space_id, h.heartbeat FROM eyes e JOIN sites s ON s.org_id = e.org_id AND s.site_id = e.site_id
		LEFT JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id
		WHERE e.org_id = $1 AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved)
		ORDER BY lower(e.name), e.eye_id`, orgID)
	var err error
	if in.eyes, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (offerEye, error) {
		e := offerEye{met: map[spaceAddress]bool{}}
		var id string
		var raw []byte
		if err := row.Scan(&id, &e.home, &raw); err != nil {
			return e, err
		}
		e.planEye = in.plan.eyes[id]
		h := &eyev1.Heartbeat{}
		if err := proto.Unmarshal(raw, h); err != nil {
			return e, fmt.Errorf("the heartbeat of eye %s: %w", id, err)
		}
		e.legs, e.gateways = h.GetHostAddresses(), h.GetDefaultGateways()
		return e, nil
	}); err != nil {
		return fail(err)
	}
	// Only what an eye has met on its own network says that it's the same one.
	rows, _ = tx.Query(ctx, `
		SELECT DISTINCT b.address_space_id, b.ip, s ->> 'reporter' FROM infrastructure_addresses a
		JOIN infrastructure_interfaces i ON i.org_id = a.org_id AND i.infrastructure_device_id = a.infrastructure_device_id AND i.if_index = a.if_index
		JOIN bindings b ON b.org_id = a.org_id AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.mac = i.mac AND b.closed_at IS NULL
		CROSS JOIN LATERAL jsonb_array_elements(b.sources) s
		WHERE a.org_id = $1 AND family(a.ip) = 4 AND s ->> 'method' IN ('arp', 'arp_sweep', 'arp_refresh', 'neighbor_table')`, orgID)
	var at spaceAddress
	var eye string
	if _, err := pgx.ForEachRow(rows, []any{&at.space, &at.ip, &eye}, func() error {
		if i := slices.IndexFunc(in.eyes, func(e offerEye) bool { return e.ID == eye }); i >= 0 {
			in.eyes[i].met[at] = true
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	return nil
}

// ---------------------------------------------------------------- the calls

// ListRangeOffers implements the service.
func (s settingsService) ListRangeOffers(ctx context.Context, _ *connect.Request[apiv1.ListRangeOffersRequest]) (*connect.Response[apiv1.ListRangeOffersResponse], error) {
	orgID, resp := caller(ctx).orgID, &apiv1.ListRangeOffersResponse{}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		in, err := loadOffering(ctx, tx, orgID)
		if err != nil {
			return err
		}
		scans, err := s.loadScanning(ctx, tx, orgID, s.now())
		if err != nil {
			return err
		}
		spaces := map[string]string{}
		rows, _ := tx.Query(ctx, `SELECT address_space_id, name FROM address_spaces WHERE org_id = $1`, orgID)
		var id, name string
		if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { spaces[id] = name; return nil }); err != nil {
			return fmt.Errorf("reading the address spaces: %w", err)
		}
		list, providers := in.offers()
		for _, o := range list {
			out := &apiv1.RangeOffer{
				Settings: o.settings(), Router: &apiv1.Named{Id: o.device, Name: o.name}, Interface: o.iface, Alias: o.alias, Vlan: uint32(o.vlan), VlanName: o.vlanName, //nolint:gosec // below 4095
				Addresses: uint32(math.Exp2(float64(32 - o.net.Bits()))), Eye: &apiv1.Named{Id: o.eye.ID, Name: o.eye.Name}, AddressSpace: &apiv1.Named{Id: o.space, Name: spaces[o.space]},
				Doubts: o.doubts, PortScan: scans.of(o.space, o.site, o.net, false), EyeGuard: scans.eyeChange(o.eye.ID, o.leg),
			}
			if at, ok := in.unwanted[spaceNet{o.space, o.net}]; ok {
				out.DismissedAt = timestamp(&at)
			}
			out.Chosen = len(o.doubts) == 0 && out.GetDismissedAt() == nil
			resp.Offers = append(resp.Offers, out)
		}
		for _, n := range providers {
			resp.ProviderNetworks = append(resp.ProviderNetworks, n.net.String())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

type spaceNet struct {
	space string
	net   netip.Prefix
}

// DismissRangeOffer implements the service.
func (s settingsService) DismissRangeOffer(ctx context.Context, req *connect.Request[apiv1.DismissRangeOfferRequest]) (*connect.Response[apiv1.DismissRangeOfferResponse], error) {
	err := s.changeOffer(ctx, req.Msg.GetAddressSpaceId(), req.Msg.GetCidr(), "range_offer.dismissed", func(tx pgx.Tx, who user, n netip.Prefix) (int64, error) {
		done, err := tx.Exec(ctx, `INSERT INTO range_offer_dismissals (org_id, address_space_id, cidr, dismissed_by, dismissed_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
			who.orgID, req.Msg.GetAddressSpaceId(), n, who.id, s.now())
		return done.RowsAffected(), err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.DismissRangeOfferResponse{}), nil
}

// RestoreRangeOffer implements the service.
func (s settingsService) RestoreRangeOffer(ctx context.Context, req *connect.Request[apiv1.RestoreRangeOfferRequest]) (*connect.Response[apiv1.RestoreRangeOfferResponse], error) {
	err := s.changeOffer(ctx, req.Msg.GetAddressSpaceId(), req.Msg.GetCidr(), "range_offer.restored", func(tx pgx.Tx, who user, n netip.Prefix) (int64, error) {
		done, err := tx.Exec(ctx, `DELETE FROM range_offer_dismissals WHERE org_id = $1 AND address_space_id = $2 AND cidr = $3`, who.orgID, req.Msg.GetAddressSpaceId(), n)
		return done.RowsAffected(), err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.RestoreRangeOfferResponse{}), nil
}

// changeOffer notes what somebody thinks of an offer, whether or not it's there right now. Saying it again changes
// nothing.
func (s settingsService) changeOffer(ctx context.Context, space, cidr, action string, do func(pgx.Tx, user, netip.Prefix) (int64, error)) error {
	n, err := parseNetwork(cidr, false)
	if err != nil {
		return err
	}
	who := caller(ctx)
	return s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		known, err := getSpace(ctx, tx, who.orgID, space)
		if err != nil {
			return err
		}
		changed, err := do(tx, who, n)
		if err != nil {
			return fmt.Errorf("changing an offer: %w", err)
		}
		if changed == 0 {
			leaveOut(ctx)
			return nil
		}
		return s.record(ctx, tx, logged{action, n.String(), n.String(), compare(nil, facts{"address_space": known.GetName()})})
	})
}
