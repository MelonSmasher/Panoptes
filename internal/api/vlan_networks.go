package api

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

var (
	// trailing is the number at the end of an interface's name, which is mostly its VLAN: eth1.30, br30, Vlan30, Vl30.
	trailing = regexp.MustCompile(`(?i)(?:\.|^vl(?:an)?(?:-interface)?[- ]?|^br|^bridge|^irb\.|^ve)(\d{1,4})$`)
	// routed is the name of an interface that says its VLAN's name in front of its address, as EXOS has it.
	routed = regexp.MustCompile(`^(.+) rtif\([0-9./]+\)$`)
)

// vlanByName is the VLAN of an interface that has an address, by the interface's name and what the switch calls its VLANs, or 0.
func vlanByName(iface string, names map[int]string) int {
	if m := routed.FindStringSubmatch(iface); m != nil {
		found := 0
		for v, name := range names {
			if name == m[1] {
				if found != 0 {
					return 0 // it's one of two
				}
				found = v
			}
		}
		return found
	}
	if m := trailing.FindStringSubmatch(iface); m != nil {
		if v, err := strconv.Atoi(m[1]); err == nil && v > 0 && v < 4095 {
			return v
		}
	}
	return 0
}

// vlanNames reads what the switches of an organization call their VLANs, or only what some of them do.
func vlanNames(ctx context.Context, q db.Querier, orgID string, devices []string) (map[string]map[int]string, error) {
	names := map[string]map[int]string{}
	rows, _ := q.Query(ctx, `SELECT infrastructure_device_id, vlan, name FROM infrastructure_vlans WHERE org_id = $1 AND name <> '' AND ($2::text[] IS NULL OR infrastructure_device_id = ANY ($2))`, orgID, devices)
	var device, name string
	var vlan int
	if _, err := pgx.ForEachRow(rows, []any{&device, &vlan, &name}, func() error {
		if names[device] == nil {
			names[device] = map[int]string{}
		}
		names[device][vlan] = name
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what VLANs are called: %w", err)
	}
	return names, nil
}

// listedOrNamed are the addresses that switches have by their own lists, or only by the names of their interfaces.
const listedOrNamed = `SELECT org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length FROM infrastructure_addresses
	UNION ALL SELECT org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length FROM infrastructure_named_addresses`

// vlanAddress is an address of a switch's own in a VLAN, with the length of its network.
type vlanAddress struct {
	address netip.Prefix
	name    string // what the switch calls the VLAN
	down    bool
	// device is the switch, and space the address space that it's in.
	device, space string
}

// addressesInVLANs reads which addresses the switches of an organization have in each VLAN: those at a site, or at all of them
// if that's empty, or only one switch. Addresses that are only good on their own link say nothing about a network.
func addressesInVLANs(ctx context.Context, q db.Querier, orgID, siteID, deviceID string) (map[uint32][]vlanAddress, error) {
	type row struct {
		Device string
		IP     netip.Addr
		Length int
		Iface  string
		Down   bool
		Space  string
	}
	rows, _ := q.Query(ctx, `
		SELECT a.infrastructure_device_id, a.ip, a.prefix_length, i.name, i.admin_status = 'down' OR i.oper_status NOT IN ('', 'up', 'unknown', 'dormant'), a.address_space_id
		FROM infrastructure_devices d JOIN (`+listedOrNamed+`) a USING (org_id, infrastructure_device_id)
		JOIN infrastructure_interfaces i ON i.org_id = a.org_id AND i.infrastructure_device_id = a.infrastructure_device_id AND i.if_index = a.if_index
		WHERE d.org_id = $1 AND CASE WHEN $3 = '' THEN `+inventory.InService("d")+` AND d.site_id = coalesce(nullif($2, ''), d.site_id) ELSE d.infrastructure_device_id = $3 END
			AND a.prefix_length > 0 AND NOT a.ip <<= 'fe80::/10' AND NOT a.ip <<= '169.254.0.0/16'
		ORDER BY a.ip, a.infrastructure_device_id`, orgID, siteID, deviceID)
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (x row, err error) {
		return x, r.Scan(&x.Device, &x.IP, &x.Length, &x.Iface, &x.Down, &x.Space)
	})
	if err != nil {
		return nil, fmt.Errorf("reading the addresses in VLANs: %w", err)
	}
	var devices []string
	for _, x := range all {
		devices = append(devices, x.Device)
	}
	slices.Sort(devices)
	if devices = slices.Compact(devices); len(devices) == 0 {
		return nil, nil
	}
	names, err := vlanNames(ctx, q, orgID, devices)
	if err != nil {
		return nil, err
	}
	found := map[uint32][]vlanAddress{}
	for _, x := range all {
		if v := vlanByName(x.Iface, names[x.Device]); v != 0 {
			found[uint32(v)] = append(found[uint32(v)], vlanAddress{netip.PrefixFrom(x.IP, x.Length), names[x.Device][v], x.Down, x.Device, x.Space}) //nolint:gosec // 1 to 4094
		}
	}
	return found, nil
}

// networksOf returns the networks that some addresses are in, each once for every name that a VLAN has there, in the order of the names.
func networksOf(own []vlanAddress, names []string) []*apiv1.Vlan_Network {
	type key struct {
		net  netip.Prefix
		name string
	}
	var keys []key
	for _, a := range own {
		keys = append(keys, key{a.address.Masked(), a.name})
	}
	at := func(name string) int {
		if i := slices.Index(names, name); i >= 0 {
			return i
		}
		return len(names)
	}
	slices.SortFunc(keys, func(a, b key) int {
		return cmp.Or(cmp.Compare(at(a.name), at(b.name)), cmp.Compare(a.name, b.name), a.net.Compare(b.net))
	})
	var list []*apiv1.Vlan_Network
	for _, k := range slices.Compact(keys) {
		list = append(list, &apiv1.Vlan_Network{Cidr: k.net.String(), Name: k.name})
	}
	return list
}
