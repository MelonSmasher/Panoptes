package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/conventions"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// network is what the administrator has set up in one organization: which eye looks at
// what. Everything that eyes send is checked against it.
type network struct {
	caps       caps
	eyes       map[string]eyeRow
	ranges     []rangeRow
	exclusions []exclusionRow
	// visitors are the networks that are for visitors.
	visitors []visitorsRow
	pending  bool // marks awaiting review
	// beside are the IPv6 networks, each with an IPv4 network on the same interface, if anything is for visitors.
	beside    []besideRow
	schedules []scheduleRow
	devices   []deviceRow
	// served says which routers' caches have the hosts of each routed range.
	served []servedRange
	// managed are the networks where eyes ask for SNMPv3 engines, and tries the first looks that they take there.
	managed []managedRow
	tries   map[string]tryRow
	// macs says which locally administered MAC addresses nobody made up.
	macs *identity.MACRules
}

// deviceRow is a switch, router or access point that's polled.
type deviceRow struct {
	ID, Name, Site, Space string
	// Eye is the one that polls it, or "" if nobody does.
	Eye     string
	Address netip.Addr
	// Device is its ID in the inventory, or "" before it has answered.
	Device string
	Added  time.Time
	// VRFs are its address spaces apart from Space, by the VRFs' names.
	VRFs map[string]string
	// Neighbors is how often its neighbor cache is read, if somebody has set that. Zero: the default. An eye may
	// read it more often than that, but then it leaves out what hasn't changed. So this, or the default if that's
	// longer, is how far apart two readings of a cache can be.
	Neighbors time.Duration
	// ByNetwork says that it's read because of a management network. See stillIt.
	ByNetwork bool
	// MovedAfter is the newest config that its eye had when it got this device, or another address for it, or 0.
	MovedAfter int64
	// V2C says that it's read over SNMPv2c, so nobody signs what it says.
	V2C bool
	// FirstLook says that Panoptes is only finding out what it is, over SNMPv2c. Until
	// then, it gets no place in the inventory. See settleOne in internal/api/gear_v2c_itself.go.
	FirstLook bool
}

// spaces are the address spaces that it's in.
func (d deviceRow) spaces() []identity.SpaceID {
	list := []identity.SpaceID{identity.SpaceID(d.Space)}
	for _, s := range d.VRFs {
		list = append(list, identity.SpaceID(s))
	}
	return list
}

// scheduleRow is a method that runs on a range, or for the ones that look at an interface, on
// the range's.
type scheduleRow struct {
	Range, Eye, Interface, Method string
	Every                         time.Duration
}

type eyeRow struct {
	ID, Site, Name string
	// Routed is the address space that the eye's routed ranges are in.
	Routed string
}

type rangeRow struct {
	ID, Site, Space, Eye string
	Attached             bool
	Prefix               netip.Prefix
	// Interface is only set for attached ranges.
	Interface string
}

type exclusionRow struct {
	Space  string // "": in every address space
	Prefix netip.Prefix
}

func loadNetwork(ctx context.Context, q db.Querier, org string) (*network, error) {
	n := &network{eyes: map[string]eyeRow{}}
	wrap := func(what string, err error) error { return fmt.Errorf("ingest: loading the %s: %w", what, err) }

	rows, _ := q.Query(ctx, `SELECT eye_id, site_id, name, routed_address_space_id FROM eyes WHERE org_id = $1`, org)
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eyeRow])
	if err != nil {
		return nil, wrap("eyes", err)
	}
	for _, e := range eyes {
		n.eyes[e.ID] = e
	}
	rows, _ = q.Query(ctx, `SELECT range_id, site_id, address_space_id, eye_id, kind = 'attached', cidr, coalesce(interface, '')
		FROM ranges WHERE org_id = $1 ORDER BY range_id`, org)
	if n.ranges, err = pgx.CollectRows(rows, pgx.RowToStructByPos[rangeRow]); err != nil {
		return nil, wrap("ranges", err)
	}
	rows, _ = q.Query(ctx, `SELECT coalesce(address_space_id, ''), cidr FROM exclusions WHERE org_id = $1`, org)
	if n.exclusions, err = pgx.CollectRows(rows, pgx.RowToStructByPos[exclusionRow]); err != nil {
		return nil, wrap("exclusions", err)
	}
	if err = n.loadVisitorNetworks(ctx, q, org); err != nil {
		return nil, wrap("networks for visitors", err)
	}
	if len(n.visitors) > 0 {
		if n.beside, err = loadBeside(ctx, q, org); err != nil {
			return nil, wrap("IPv6 networks", err)
		}
	}
	rows, _ = q.Query(ctx, `SELECT range_id, eye_id, coalesce(interface, ''), method, every FROM range_schedules WHERE org_id = $1`, org)
	if n.schedules, err = pgx.CollectRows(rows, pgx.RowToStructByPos[scheduleRow]); err != nil {
		return nil, wrap("schedules", err)
	}
	rows, _ = q.Query(ctx, `SELECT d.infrastructure_device_id, d.name, d.site_id, d.address_space_id, coalesce(d.poller_eye_id, ''), d.address, coalesce(d.device_id, ''), d.created_at,
			coalesce((SELECT jsonb_object_agg(v.vrf, v.address_space_id) FROM infrastructure_vrfs v
				WHERE v.org_id = d.org_id AND v.infrastructure_device_id = d.infrastructure_device_id), '{}'),
			coalesce((SELECT s.neighbors_every FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), '0'), d.by_network, d.moved_after,
			coalesce((SELECT (`+mayuse.VersionInUse("s")+`) <> 'v3' FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), false),
			coalesce((SELECT s.first_look FROM infrastructure_snmp s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id), false)
		FROM infrastructure_devices d WHERE d.org_id = $1 AND `+inventory.InService("d")+` ORDER BY d.infrastructure_device_id COLLATE "C"`, org)
	if n.devices, err = pgx.CollectRows(rows, pgx.RowToStructByPos[deviceRow]); err != nil {
		return nil, wrap("polled devices", err)
	}
	if n.served, err = loadServed(ctx, q, org); err != nil {
		return nil, err
	}
	if n.managed, err = loadManaged(ctx, q, org); err != nil {
		return nil, err
	}
	if n.tries, err = loadTries(ctx, q, org); err != nil {
		return nil, err
	}
	if n.macs, err = conventions.Rules(ctx, q, org); err != nil {
		return nil, wrap("conventions", err)
	}
	return n, nil
}

// rangeEvery returns how often a method runs on a range, or zero if it doesn't.
func (n *network) rangeEvery(rangeID, method string) time.Duration {
	for _, s := range n.schedules {
		if s.Range == rangeID && s.Method == method {
			return s.Every
		}
	}
	return 0
}

// interfaceEvery returns how often a method runs on an eye's interface, or zero if it doesn't.
// If there are several ranges on it, that's what the one with the shortest interval says.
func (n *network) interfaceEvery(eye, iface, method string) time.Duration {
	var shortest time.Duration
	for _, s := range n.schedules {
		if s.Eye == eye && s.Interface == iface && s.Method == method && (shortest == 0 || s.Every < shortest) {
			shortest = s.Every
		}
	}
	return shortest
}

// assigned returns the range that a run was about, if it's the eye's, and is still what it
// was when the eye looked at it.
func (n *network) assigned(o origin, method envelopev1.Method, t *envelopev1.RangeTarget) (rangeRow, error) {
	i := slices.IndexFunc(n.ranges, func(r rangeRow) bool { return r.ID == t.GetRangeId() && r.Eye == o.eye })
	if i < 0 {
		return rangeRow{}, reject(ReasonUnassigned, "range %q isn't one of the eye's", t.GetRangeId())
	}
	r := n.ranges[i]
	prefix, _ := prefixOf(t.GetPrefix())
	if r.Space != t.GetAddressSpaceId() || r.Prefix != prefix {
		return rangeRow{}, reject(ReasonUnassigned, "range %s is %s in %s now, not %s in %q",
			r.ID, r.Prefix, r.Space, prefix, t.GetAddressSpaceId())
	}
	switch method {
	case envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_ARP_REFRESH:
		if !r.Attached {
			return rangeRow{}, reject(ReasonUnassigned, "range %s is routed, so ARP can't reach it", r.ID)
		}
	case envelopev1.Method_METHOD_IP_SWEEP:
		if r.Attached {
			return rangeRow{}, reject(ReasonUnassigned, "range %s is attached, so it's swept with ARP", r.ID)
		}
	}
	return r, nil
}

// polls checks that a device is one that the eye polls, and that it was when it was read. If it has moved since then,
// something else can be at the address that it was read at. The eye's clock doesn't say that, but its config does.
func (n *network) polls(o origin, t *envelopev1.DeviceTarget, configVersion uint64) error {
	if n.tries[t.GetInfrastructureDeviceId()].Eye == o.eye && o.eye != "" {
		return nil // or takes a first look at
	}
	if i := slices.IndexFunc(n.devices, func(d deviceRow) bool { return d.ID == t.GetInfrastructureDeviceId() && d.Eye == o.eye }); i >= 0 {
		if after := n.devices[i].MovedAfter; after > 0 && configVersion > 0 && configVersion <= uint64(after) { //nolint:gosec // versions count up from 1
			return reject(ReasonUnassigned, "device %q was read under config %d, and has moved since", t.GetInfrastructureDeviceId(), configVersion)
		}
		return nil
	}
	return reject(ReasonUnassigned, "device %q isn't one that the eye polls", t.GetInfrastructureDeviceId())
}

// watches checks that an eye's interface can be in the address space it says: one that has a
// range of the eye's, or the one that it routes in.
func (n *network) watches(o origin, i *envelopev1.EyeInterface) error {
	space := i.GetAddressSpaceId()
	if space == n.eyes[o.eye].Routed || slices.ContainsFunc(n.ranges, func(r rangeRow) bool { return r.Eye == o.eye && r.Space == space }) {
		return nil
	}
	return reject(ReasonUnassigned, "the eye has nothing in address space %q", space)
}

// knownInterface reports whether one of the eye's ranges is on this interface. The eye may well have
// others, but there's only its word for them. What it finds there counts, and so does the coverage
// of some of them, but their runs aren't kept.
func (n *network) knownInterface(eye, iface string) bool {
	return slices.ContainsFunc(n.ranges, func(r rangeRow) bool { return r.Attached && r.Eye == eye && r.Interface == iface })
}

// siteOn returns the site of something seen on an eye's interface: that of the range there
// that has the address, or of any range there, or else the eye's own.
func (n *network) siteOn(o origin, iface, space string, ip netip.Addr) string {
	site := ""
	for _, r := range n.ranges {
		if r.Eye != o.eye || !r.Attached || r.Interface != iface || r.Space != space {
			continue
		}
		if r.Prefix.Contains(ip) {
			return r.Site
		}
		if site == "" {
			site = r.Site
		}
	}
	if site == "" {
		site = n.eyes[o.eye].Site
	}
	return site
}

// covering returns the ranges that an address is in.
func (n *network) covering(space string, ip netip.Addr) []rangeRow {
	var out []rangeRow
	for _, r := range n.ranges {
		if r.Space == space && r.Prefix.Contains(ip) {
			out = append(out, r)
		}
	}
	return out
}

// elsewhere reports whether an address belongs to a range that isn't on this interface of the
// eye. A host there can't be heard here, so whoever says that it has the address is wrong. An
// address in no range at all could be anywhere.
func (n *network) elsewhere(eye, iface, space string, ip netip.Addr) bool {
	ranges := n.covering(space, ip)
	return len(ranges) > 0 && !slices.ContainsFunc(ranges, func(r rangeRow) bool {
		return r.Attached && r.Eye == eye && r.Interface == iface
	})
}

// excluded reports whether nobody may touch an address.
func (n *network) excluded(space string, ip netip.Addr) bool {
	return slices.ContainsFunc(n.exclusions, func(e exclusionRow) bool {
		return (e.Space == "" || e.Space == space) && e.Prefix.Contains(ip)
	})
}

// exclusionsIn returns the exclusions that touch a network, in order.
func (n *network) exclusionsIn(space string, prefix netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range n.exclusions {
		if (e.Space == "" || e.Space == space) && e.Prefix.Overlaps(prefix) {
			out = append(out, e.Prefix)
		}
	}
	return sortedPrefixes(out)
}

func sortedPrefixes(list []netip.Prefix) []netip.Prefix {
	slices.SortFunc(list, netip.Prefix.Compare)
	return slices.Compact(list)
}
