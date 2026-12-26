package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// newGateways is how many virtual gateways a segment can have in a day that are news, and
	// firstGateways how many in its baseline. Whoever makes them up has a byte for the group, and any
	// address, and each would be an event.
	newGateways, firstGateways = 20, 1000
	// gatewayKept is how long one is remembered after it was seen for the last time. After that, it's news
	// again.
	gatewayKept = 90 * 24 * time.Hour
	// gatewayEvery is how often it's written down that one is still there.
	gatewayEvery = time.Hour
)

// virtualGateway is one that was seen: an address, and the group of routers that shares it.
type virtualGateway struct {
	space, eye string
	// segment is the eye's interface, or the router that had it in its cache. Then iface is empty.
	segment, iface string
	ip             netip.Addr
	mac            identity.MAC
	protocol       eventsv1.VirtualGateway_Protocol
	group          int
	at             time.Time
	baseline       bool
}

// name is that of the protocol. A group that's changed to a newer version of it is still the same one.
func (g virtualGateway) name() string {
	return strings.ToLower(strings.TrimRight(strings.TrimPrefix(g.protocol.String(), "PROTOCOL_"), "0123456789"))
}

var gatewayProtocols = map[identity.GatewayProtocol]eventsv1.VirtualGateway_Protocol{
	identity.VRRPv4: eventsv1.VirtualGateway_PROTOCOL_VRRP4, identity.VRRPv6: eventsv1.VirtualGateway_PROTOCOL_VRRP6,
	identity.HSRPv1: eventsv1.VirtualGateway_PROTOCOL_HSRP1, identity.HSRPv2: eventsv1.VirtualGateway_PROTOCOL_HSRP2, identity.GLBP: eventsv1.VirtualGateway_PROTOCOL_GLBP,
}

// gateways lists the virtual gateways in the batch, each once, as it was seen first.
func (e *evidence) gateways() []virtualGateway {
	var list []virtualGateway
	add := func(g virtualGateway, at, received time.Time) {
		v, ok := identity.ParseVirtualGateway(g.mac)
		if !ok || !g.ip.IsValid() || g.ip.IsUnspecified() || g.ip.IsMulticast() || g.ip.IsLoopback() {
			return
		}
		g.ip, g.protocol, g.group = g.ip.Unmap().WithZone(""), gatewayProtocols[v.Protocol], v.Group
		g.at, _ = hold(at, received)
		list = append(list, g)
	}
	// What a router says, its eye has read.
	router := func(id string) (eye string, ok bool) {
		i := slices.IndexFunc(e.net.devices, func(d deviceRow) bool { return d.ID == id })
		if i < 0 {
			return "", false
		}
		return e.net.devices[i].Eye, true
	}
	for _, o := range e.batch.Observations {
		g := virtualGateway{space: string(o.Space), eye: o.Reporter, ip: o.IP, mac: o.MAC, baseline: o.Baseline}
		if eye, ok := router(o.Reporter); ok {
			g.eye, g.segment = eye, o.Reporter
		} else {
			_, g.iface, _ = strings.Cut(string(o.Link), "/")
			g.segment = g.iface
		}
		add(g, o.ObservedAt, o.ReceivedAt)
	}
	for _, p := range e.batch.CachePolls {
		eye, _ := router(p.Table.Router)
		for _, c := range p.Entries {
			add(virtualGateway{space: string(c.Space), eye: eye, segment: p.Table.Router, ip: c.IP, mac: c.MAC, baseline: p.Baseline}, p.StartedAt, p.ReceivedAt)
		}
	}
	same := func(a, b virtualGateway) int { // also the order to write them in, so that two processes can't wait for each other
		return cmp.Or(cmp.Compare(a.space, b.space), a.ip.Compare(b.ip), cmp.Compare(a.name(), b.name()), cmp.Compare(a.group, b.group))
	}
	slices.SortStableFunc(list, func(a, b virtualGateway) int { return cmp.Or(same(a, b), a.at.Compare(b.at), a.mac.Compare(b.mac)) })
	return slices.CompactFunc(list, func(a, b virtualGateway) bool { return same(a, b) == 0 })
}

// noteGateways writes down the virtual gateways that were seen, and sends gateway.new for those that
// nobody had seen before.
func (e *evidence) noteGateways(ctx context.Context, tx *inventory.Tx) error {
	for _, g := range e.gateways() {
		if err := e.noteGateway(ctx, tx, g); err != nil {
			return fmt.Errorf("ingest: noting a virtual gateway: %w", err)
		}
	}
	return nil
}

func (e *evidence) noteGateway(ctx context.Context, tx *inventory.Tx, g virtualGateway) error {
	key := []any{string(e.batch.Org), g.space, g.ip, g.name(), g.group}
	var last time.Time
	err := tx.QueryRow(ctx, `SELECT last_seen FROM virtual_gateways WHERE (org_id, address_space_id, ip, protocol, group_number) = ($1, $2, $3, $4, $5)`, key...).Scan(&last)
	if err == nil {
		if g.at.Sub(last) >= gatewayEvery {
			_, err = tx.Exec(ctx, `UPDATE virtual_gateways SET last_seen = greatest(last_seen, $6) WHERE (org_id, address_space_id, ip, protocol, group_number) = ($1, $2, $3, $4, $5)`, append(key, g.at)...)
		}
		return err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	most, since := newGateways, g.at.Add(-24*time.Hour)
	if g.baseline {
		most, since = firstGateways, time.Time{}
	}
	done, err := tx.Exec(ctx, `INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen)
		SELECT $1, $2, $3, $4, $5, $6::text::macaddr, $7::text, $8::text, $9::boolean, $10::timestamptz, $10
		WHERE (SELECT count(*) FROM virtual_gateways WHERE org_id = $1 AND eye_id = $7 AND segment = $8 AND baseline = $9 AND first_seen > $11) < $12
		ON CONFLICT DO NOTHING`, append(key, g.mac.String(), g.eye, g.segment, g.baseline, g.at, since, most)...)
	if err != nil {
		return err
	}
	if done.RowsAffected() == 0 {
		e.ignore("too_many_gateways")
		return nil
	}
	ev := &eventsv1.GatewayNew{
		AddressSpaceId: g.space, Ip: g.ip.AsSlice(), Mac: g.mac[:], EyeId: g.eye, Interface: g.iface,
		Gateway: &eventsv1.VirtualGateway{Protocol: g.protocol, Group: uint32(g.group)}, //nolint:gosec // 12 bits at most
	}
	var device *string
	if from := e.vouched[gatewayKey{g.space, g.mac, g.ip}].srcMAC; !from.IsZero() {
		ev.SaidBy = from[:]
		rows, _ := tx.Query(ctx, `SELECT device_id FROM device_macs WHERE org_id = $1 AND mac = $2::text::macaddr AND address_space_id IN ('', $3)
			ORDER BY address_space_id DESC LIMIT 1`, string(e.batch.Org), from.String(), g.space)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(ids) > 0 {
			device = &ids[0]
		}
		if ev.PluggedIn, err = pluggedIn(ctx, tx, string(e.batch.Org), g.space, from); err != nil {
			return err
		}
	}
	tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(g.at), Baseline: g.baseline, DeviceId: device, Detail: &eventsv1.Event_GatewayNew{GatewayNew: ev}})
	return nil
}

// gatewayKey is a virtual gateway's MAC address at an address.
type gatewayKey struct {
	space string
	mac   identity.MAC
	ip    netip.Addr
}

// vouch notes who has said first that a virtual gateway has an address.
func (e *evidence) vouch(h heard, mac identity.MAC, ip netip.Addr) {
	k := gatewayKey{h.space, mac, ip.Unmap().WithZone("")}
	if was, ok := e.vouched[k]; ok && !h.at.Before(was.at) {
		return
	}
	if e.vouched == nil {
		e.vouched = map[gatewayKey]heard{}
	}
	e.vouched[k] = h
}

// onlyBehind is whether a location l is only somewhere behind the port. If nobody noted that when the host got there, it goes by
// what the port is now.
const onlyBehind = `NOT coalesce(l.exact, NOT (SELECT i.leads_on FROM infrastructure_interfaces i WHERE i.org_id = l.org_id AND i.infrastructure_device_id = l.infrastructure_device_id AND i.name = l.port), true)`

// pluggedIn returns the switch port where a MAC address is, or nil if there's none or several.
func pluggedIn(ctx context.Context, tx pgx.Tx, org, space string, mac identity.MAC) (*eventsv1.Location, error) {
	rows, _ := tx.Query(ctx, `SELECT l.switch_device_id, l.port, min(l.vlan)::bigint, count(DISTINCT l.vlan), bool_or(`+onlyBehind+`) FROM locations l JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
		WHERE l.org_id = $1 AND l.mac = $2::text::macaddr AND i.address_space_id = $3 AND l.current GROUP BY 1, 2 LIMIT 2`, org, mac.String(), space)
	var list []*eventsv1.Location
	var id, port string
	var vlan uint32
	var vlans int
	var behind bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &port, &vlan, &vlans, &behind}, func() error {
		l := &eventsv1.Location{SwitchDeviceId: id, Port: port, SomewhereBehind: behind}
		if vlans == 1 && vlan != 0 {
			l.Vlan = &vlan
		}
		list = append(list, l)
		return nil
	}); err != nil {
		return nil, err
	}
	if len(list) != 1 {
		return nil, nil //nolint:nilnil // see above
	}
	return list[0], nil
}
