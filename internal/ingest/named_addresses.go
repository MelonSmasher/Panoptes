package ingest

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

var (
	isEXOS = regexp.MustCompile(`(?i)xos|switch ?engine`)
	// routes is how EXOS calls the interface of a VLAN that has an address, with the VLAN's name in front of it.
	routes = regexp.MustCompile(`(?:^| )rtif\(([0-9.]+/[0-9]+)\)$`)
)

// extremeEnterprise is what Extreme's products say they are starts with.
const extremeEnterprise = "1.3.6.1.4.1.1916."

// namedAddress is an address that's in the name of an interface.
type namedAddress struct {
	ip     netip.Addr
	length uint32
	index  uint32
	up     bool
}

// namedAddresses are the IPv4 addresses in the names of a switch's interfaces, each once. EXOS can end its list of addresses
// after the first one, but its interfaces go on saying theirs, also while they're down. No other maker's names mean that. A name
// doesn't say which virtual router the interface is in, so one address in the names of two interfaces isn't in the answer.
func namedAddresses(system systemRow, ports *topology.Ports) []namedAddress {
	if ports == nil || !strings.HasPrefix(strings.TrimPrefix(system.ObjectID, "."), extremeEnterprise) || !isEXOS.MatchString(system.Description) {
		return nil
	}
	found := map[netip.Addr][]namedAddress{}
	for _, p := range ports.List {
		m := routes.FindStringSubmatch(p.Name)
		if m == nil {
			continue
		}
		net, err := netip.ParsePrefix(m[1])
		if err != nil || !aHosts(net) {
			continue
		}
		found[net.Addr()] = append(found[net.Addr()], namedAddress{net.Addr(), uint32(net.Bits()), p.IfIndex, p.Oper == envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP}) //nolint:gosec // 1 to 32
	}
	var list []namedAddress
	for _, n := range found {
		if len(n) == 1 {
			list = append(list, n[0])
		}
	}
	slices.SortFunc(list, func(a, b namedAddress) int { return cmp.Or(a.ip.Compare(b.ip), cmp.Compare(a.index, b.index)) })
	return list
}

// aHosts reports whether an interface can have an IPv4 address in its network: it's not the network itself, nor everybody in it.
func aHosts(net netip.Prefix) bool {
	ip := net.Addr()
	if !ip.Is4() || net.Bits() == 0 || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.As4()[0] >= 240 {
		return false
	}
	if net.Bits() > 30 {
		return true
	}
	a := ip.As4()
	host := uint32(1)<<(32-net.Bits()) - 1
	in := (uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])) & host
	return in != 0 && in != host
}

// leftOut returns the addresses in the names of a device's interfaces that its list, which has these, leaves out. There are none if the list has
// as many IPv4 addresses as the names: then it's whole. With virtual routers that somebody has told apart, nobody knows which one a name is about.
func (p *polled) leftOut(listed map[identity.AddrKey]bool) []namedAddress {
	named, n := namedAddresses(p.system, p.ports), 0
	for k := range listed {
		if k.IP.Is4() {
			n++
		}
	}
	if len(p.VRFs) > 0 || n >= len(named) {
		return nil
	}
	return slices.DeleteFunc(named, func(a namedAddress) bool { return listed[identity.AddrKey{Space: identity.SpaceID(p.Space), IP: a.ip}] })
}

// takeNamed notes the addresses that only the names of a device's interfaces say. They're there to be shown, and to understand what an eye has
// seen. Nobody has seen the device answer there, so they're nobody's sighting, and they take nothing from anybody. If its interfaces aren't known
// at the moment, what's there stays.
//
// The names are as old as the reading of the interfaces, and not as that of the addresses: with each new one of the interfaces, the list from
// before is gone through again.
func (s *switches) takeNamed(ctx context.Context, p *polled, named []namedAddress) error {
	if p.ports == nil {
		return nil
	}
	var ips []netip.Addr
	var indexes []int64
	var lengths []int32
	var up []bool
	for _, a := range named {
		ips, indexes, lengths, up = append(ips, a.ip), append(indexes, int64(a.index)), append(lengths, int32(a.length)), append(up, a.up) //nolint:gosec // 1 to 32
	}
	if _, err := s.Exec(ctx, `DELETE FROM infrastructure_named_addresses o WHERE org_id = $1 AND infrastructure_device_id = $2
			AND NOT EXISTS (SELECT 1 FROM unnest($4::inet[]) AS n (ip) WHERE n.ip = o.ip AND o.address_space_id = $3)`, s.org, p.ID, p.Space, ips); err != nil {
		return fmt.Errorf("ingest: forgetting addresses that no interface's name says any more: %w", err)
	}
	if _, err := s.Exec(ctx, `INSERT INTO infrastructure_named_addresses AS o (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length, up_since)
			SELECT $1::text, $2::text, $3::text, n.ip, n.if_index, n.length, CASE WHEN n.up THEN $8::timestamptz END FROM unnest($4::inet[], $5::bigint[], $6::integer[], $7::boolean[]) AS n (ip, if_index, length, up)
			ON CONFLICT (org_id, infrastructure_device_id, address_space_id, ip) DO UPDATE SET if_index = EXCLUDED.if_index, prefix_length = EXCLUDED.prefix_length,
				up_since = CASE WHEN EXCLUDED.up_since IS NOT NULL THEN coalesce(o.up_since, EXCLUDED.up_since) END
			WHERE (o.if_index, o.prefix_length, o.up_since IS NULL) IS DISTINCT FROM (EXCLUDED.if_index, EXCLUDED.prefix_length, EXCLUDED.up_since IS NULL)`, s.org, p.ID, p.Space, ips, indexes, lengths, up, p.readAt["interfaces_at"]); err != nil {
		return fmt.Errorf("ingest: storing the addresses in the names of a device's interfaces: %w", err)
	}
	return nil
}
