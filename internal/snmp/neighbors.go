package snmp

import (
	"bytes"
	"net/netip"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The tables that hold ARP and IPv6 neighbor caches, and the ones that hold addresses. The
// Cisco ones are read from every device, because the order in which SNMP::Info tries them is
// the same for all.
var (
	atTable               = mib("atTable", "1.3.6.1.2.1.3.1.1")
	ipNetToMediaTable     = mib("ipNetToMediaTable", "1.3.6.1.2.1.4.22.1")
	ipNetToPhysicalTable  = mib("ipNetToPhysicalTable", "1.3.6.1.2.1.4.35.1")
	ipv6NetToMediaTable   = mib("ipv6NetToMediaTable", "1.3.6.1.2.1.55.1.12.1")
	cInetNetToMediaTable  = mib("cInetNetToMediaTable", "1.3.6.1.4.1.9.10.86.1.1.3.1")
	ipAddrTable           = mib("ipAddrTable", "1.3.6.1.2.1.4.20.1")
	ipAddressTable        = mib("ipAddressTable", "1.3.6.1.2.1.4.34.1")
	ipAddressPrefixTable  = mib("ipAddressPrefixTable", "1.3.6.1.2.1.4.32.1")
	ipv6AddrTable         = mib("ipv6AddrTable", "1.3.6.1.2.1.55.1.8.1")
	cIpAddressTable       = mib("cIpAddressTable", "1.3.6.1.4.1.9.10.86.1.1.2.1")
	cIpAddressPrefixTable = mib("cIpAddressPrefixTable", "1.3.6.1.4.1.9.10.86.1.1.1.1")
	inetCidrRouteTable    = mib("inetCidrRouteTable", "1.3.6.1.2.1.4.24.7.1")
	ipCidrRouteTable      = mib("ipCidrRouteTable", "1.3.6.1.2.1.4.24.4.1")
	ipRouteTable          = mib("ipRouteTable", "1.3.6.1.2.1.4.21.1")
)

// A cache is a table of neighbors: where it is, and how its rows are found.
type cache struct {
	table   table
	from    envelopev1.RouterNeighborTable
	mac     uint32 // the column with the MAC address
	kind    uint32 // the column with the type of entry, or 0
	state   uint32 // the column that says how sure the device is of an entry, or 0
	address func(index oid.OID) (netip.Addr, bool)
	types   map[uint32]envelopev1.RouterNeighborType // if they aren't IP-MIB's
}

var (
	cacheAT = cache{
		table: atTable, from: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_AT, mac: 2,
		address: func(index oid.OID) (netip.Addr, bool) {
			if len(index) != 5 || index[0] != 1 { // the only kind of address it can hold
				return netip.Addr{}, false
			}
			return plainAddress(index[1:])
		},
	}
	cacheNetToMedia = cache{
		table: ipNetToMediaTable, from: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_MEDIA,
		mac: 2, kind: 4, address: plainAddress,
	}
	cacheNetToPhysical = cache{
		table: ipNetToPhysicalTable, from: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_PHYSICAL,
		mac: 4, kind: 6, state: 7, address: typedAddress,
	}
	cacheCisco = cache{
		table: cInetNetToMediaTable, from: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_C_INET_NET_TO_MEDIA,
		mac: 3, kind: 5, address: typedAddress,
	}
	cacheIPv6 = cache{
		table: ipv6NetToMediaTable, from: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IPV6_NET_TO_MEDIA,
		mac: 2, kind: 3,
		address: func(index oid.OID) (netip.Addr, bool) {
			// Windows puts the length in front.
			if len(index) == 17 && index[0] == 16 {
				index = index[1:]
			}
			return plainAddress(index)
		},
		types: map[uint32]envelopev1.RouterNeighborType{
			1: envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_OTHER,
			2: envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_DYNAMIC,
			3: envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_STATIC,
			4: envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_LOCAL,
		},
	}
)

// plainAddress reads an address that takes up a whole index.
func plainAddress(index oid.OID) (netip.Addr, bool) {
	b, fits := index.Bytes()
	a, ok := netip.AddrFromSlice(b)
	// The contract has one form for each address, and it isn't IPv4 in IPv6.
	return a, fits && ok && !a.Is4In6()
}

// Kinds of addresses in an index (INET-ADDRESS-MIB). The ones with a zone have the number of
// an interface after the address, which these tables have somewhere else too.
const (
	kindIPv4  = 1
	kindIPv6  = 2
	kindIPv4z = 3
	kindIPv6z = 4
)

// typedAddress reads an address that comes after its kind and its length. Some devices, such
// as Cisco's Nexus and ASA, leave the length out.
func typedAddress(index oid.OID) (netip.Addr, bool) {
	if len(index) == 0 {
		return netip.Addr{}, false
	}
	size, zone := 4, 0
	switch index[0] {
	case kindIPv4:
	case kindIPv6:
		size = 16
	case kindIPv4z:
		zone = 4
	case kindIPv6z:
		size, zone = 16, 4
	default:
		return netip.Addr{}, false
	}
	switch rest := index[1:]; {
	case len(rest) == 1+size+zone && int(rest[0]) == size+zone:
		return plainAddress(rest[1 : 1+size])
	case len(rest) == size+zone:
		return plainAddress(rest[:size])
	}
	return netip.Addr{}, false
}

// typedAddressFor reads a typed address, and for Fortinet (enterprise 12356) also accepts
// FortiGate's 8×uint16 IPv6 OID encoding. A 9th trailing sub-ID is accepted only when
// trailingIfIndex is non-nil (ipAddressTable) and equals that interface index.
func typedAddressFor(index oid.OID, enterprise uint32, trailingIfIndex *uint32) (netip.Addr, bool) {
	if a, ok := typedAddress(index); ok {
		return a, true
	}
	if enterprise != penFortinet || len(index) < 9 || index[0] != kindIPv6 {
		return netip.Addr{}, false
	}
	rest := index[1:]
	switch len(rest) {
	case 8:
	case 9:
		if trailingIfIndex == nil || rest[8] != *trailingIfIndex {
			return netip.Addr{}, false
		}
	default:
		return netip.Addr{}, false
	}
	var raw [16]byte
	hasWord := false
	for i := range 8 {
		w := rest[i]
		if w > 0xffff {
			return netip.Addr{}, false
		}
		if w > 0xff {
			hasWord = true
		}
		raw[2*i] = byte(w >> 8)
		raw[2*i+1] = byte(w & 0xff)
	}
	if !hasWord {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(raw[:])
	return a, ok && !a.Is4In6()
}

// readNeighbors reads a router's caches in SNMP::Info's order.
//
// For IPv4, that's ipNetToMediaTable, then atTable, then ipNetToPhysicalTable. There's one
// exception: some routers only have their own 127.x addresses in the older two and keep the
// real cache in the last, so then that's first.
//
// For IPv6, it's ipNetToPhysicalTable, then cInetNetToMediaTable, then ipv6NetToMediaTable.
// SNMP::Info stops at the first one with any rows. This goes on until there are IPv6 rows.
//
// A switch that doesn't route has its gateway in one of them, and will never have anything in the others. Those are only
// read again after a while. If there's nothing in any of them, the whole method waits for as long, and then reads all.
func readNeighbors(_ profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	rows := chunk.GetSnmpNeighbors()

	older, allOK := r.cached(cacheNetToMedia)
	if len(older) == 0 {
		var ok bool
		older, ok = r.cached(cacheAT)
		allOK = allOK && ok
	}
	newer, ok := r.cached(cacheNetToPhysical)
	allOK = allOK && ok

	onlyLoopback := true
	for _, n := range older {
		onlyLoopback = onlyLoopback && n.address.IsLoopback()
	}
	v4 := family(newer, true)
	if !onlyLoopback || len(v4) == 0 {
		v4 = withStates(older, v4)
	}
	v6 := family(newer, false)
	for _, c := range []cache{cacheCisco, cacheIPv6} {
		if len(v6) > 0 {
			break
		}
		other, ok := r.cached(c)
		allOK = allOK && ok
		v6 = family(other, false)
	}
	for _, n := range append(v4, v6...) {
		if n.row != nil && !n.void {
			rows.Entries = append(rows.Entries, n.row)
		}
	}
	if len(older) == 0 && len(newer) == 0 && len(v6) == 0 && allOK {
		for _, c := range []cache{cacheNetToMedia, cacheAT, cacheNetToPhysical, cacheCisco, cacheIPv6} {
			delete(r.session.limits.caches, cacheKey(r.place, c.table))
		}
		r.unsupported(ipNetToMediaTable)
	}
}

// A cached entry has no row if the device doesn't know the MAC address.
type cached struct {
	address netip.Addr
	row     *envelopev1.RouterNeighborRow
	// void is whether the device says that the entry is of no use.
	void bool
}

// withStates adds to entries what another table with the same ones says about how sure the device is of
// them. If it has another MAC address for one, it's about something else.
func withStates(all, others []cached) []cached {
	type pair struct {
		ifIndex uint32
		address netip.Addr
	}
	states := map[pair]cached{}
	for _, o := range others {
		if o.row != nil {
			states[pair{o.row.IfIndex, o.address}] = o
		}
	}
	return slices.DeleteFunc(all, func(n cached) bool {
		if n.row == nil {
			return false
		}
		o, known := states[pair{n.row.IfIndex, n.address}]
		if !known || !bytes.Equal(o.row.Mac, n.row.Mac) {
			return false
		}
		n.row.State = o.row.State
		return o.void
	})
}

func family(all []cached, v4 bool) []cached {
	var out []cached
	for _, n := range all {
		if n.address.Is4() == v4 {
			out = append(out, n)
		}
	}
	return out
}

func (r *reading) cached(c cache) ([]cached, bool) {
	if r.session.limits.neverHad(r.place, c.table) {
		return nil, true
	}
	var all []cached
	byIndex, at := map[string]*envelopev1.RouterNeighborRow{}, map[string]int{}
	entries, ok := r.each(c.table, c.mac, func(index oid.OID, v value) bool {
		if len(index) < 2 {
			return false
		}
		address, isAddress := c.address(index[1:])
		if !isAddress && c.from == envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_PHYSICAL {
			address, isAddress = typedAddressFor(index[1:], r.enterprise(), nil)
		}
		mac, isMAC := v.mac()
		if !isAddress || !isMAC {
			return false
		}
		n := cached{address: address}
		if len(mac) == 6 {
			n.row = &envelopev1.RouterNeighborRow{Ip: address.AsSlice(), Mac: mac, IfIndex: index[0], Table: c.from}
			if vrf := r.place.vrf; vrf != nil {
				n.row.Vrf = proto.String(vrf.Name)
			}
			byIndex[key(index)], at[key(index)] = n.row, len(all)
		}
		all = append(all, n)
		return true
	})
	if entries > 0 || ok {
		r.session.limits.sawCache(r.place, c.table, entries > 0)
	}
	if c.kind == 0 || len(byIndex) == 0 {
		return all, ok
	}
	kindOK := true
	r.expecting(entries, func() {
		_, kindOK = r.each(c.table, c.kind, func(index oid.OID, v value) bool {
			row := byIndex[key(index)]
			if row == nil {
				return true
			}
			if c.types == nil {
				return put(&row.Type)(enum(v, envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_LOCAL))
			}
			n, _ := v.uint32()
			kind, known := c.types[n]
			return put(&row.Type)(kind, known)
		})
		if c.state == 0 {
			return
		}
		// Many devices leave this out, and the entries are good without it.
		r.minor(func() {
			r.each(c.table, c.state, func(index oid.OID, v value) bool {
				state, isNumber := v.uint32()
				i, known := at[key(index)]
				switch {
				case !known, state == stateUnknown:
				case state == stateInvalid, state == stateIncomplete:
					all[i].void = true
				default:
					return put(&all[i].row.State)(enum(v, envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_PROBE))
				}
				return isNumber
			})
		})
	})
	return all, ok && kindOK
}

// The states in IP-MIB that the contract doesn't have.
const (
	stateInvalid    = 5
	stateUnknown    = 6
	stateIncomplete = 7
)

// readAddresses reads the addresses of a device's own interfaces. IPv4 ones can be in either
// of two tables, or in both, and then the rows are put together. IPv6 ones are in the first
// of three that has any. Those of a device that says them backwards are turned around.
func readAddresses(_ profile, r *reading, chunk *envelopev1.SnapshotChunk) {
	rows := chunk.GetSnmpAddresses()

	all, allOK := r.typedAddresses(ipAddressTable, ipAddressPrefixTable)
	older, ok := r.plainAddresses()
	allOK = allOK && ok
	if at := r.session.device.address().Addr(); at.Is4() && !all.has(at) && !older.has(at) {
		all.turnIfBackwards(at)
		older.turnIfBackwards(at)
	}
	for at, row := range older.rows() {
		if known := all.find(at); known == nil {
			all.add(at, row)
		} else if known.PrefixLength == nil {
			known.PrefixLength = row.PrefixLength
		}
	}
	if !all.hasIPv6() && !r.firstLook() { // nothing goes by those before it's known which device it is
		var more addresses
		more, ok = r.typedAddresses(cIpAddressTable, cIpAddressPrefixTable)
		allOK = allOK && ok
		if !more.hasIPv6() {
			more, ok = r.ipv6Addresses()
			allOK = allOK && ok
		}
		for at, row := range more.rows() {
			if at.address.Is6() {
				all.add(at, row)
			}
		}
	}
	for _, row := range all.rows() {
		if vrf := r.place.vrf; vrf != nil {
			row.Vrf = proto.String(vrf.Name)
		}
		rows.Addresses = append(rows.Addresses, row)
	}
	if len(rows.Addresses) == 0 && allOK {
		r.unsupported(ipAddrTable)
	}
	if len(rows.Addresses) > 0 && !r.firstLook() {
		rows.DefaultRoutes = r.defaultRoutes()
	}
}

// routes is a table of routes: its column with the interface, and how the row of a default route for IPv4 begins.
type routes struct {
	table   table
	ifIndex uint32
	begins  oid.OID
	// nextHop takes the next router out of what comes after that. Without it, that's in another column.
	nextHop func(rest oid.OID) (netip.Addr, bool)
	column  uint32
}

// routeTables are the three that there are, the newest first.
var routeTables = []routes{
	{
		// The kind and the length of an address, 0.0.0.0/0, a policy, and the next router, with its kind and length.
		table: inetCidrRouteTable, ifIndex: 7, begins: oid.OID{1, 4, 0, 0, 0, 0, 0},
		nextHop: func(rest oid.OID) (netip.Addr, bool) {
			if len(rest) < 1 || uint64(rest[0]) > uint64(len(rest)-1) {
				return netip.Addr{}, false
			}
			return typedAddress(rest[1+rest[0]:])
		},
	},
	{
		// 0.0.0.0, its mask, a type of service, and the next router.
		table: ipCidrRouteTable, ifIndex: 5, begins: oid.OID{0, 0, 0, 0, 0, 0, 0, 0},
		nextHop: func(rest oid.OID) (netip.Addr, bool) {
			if len(rest) != 5 {
				return netip.Addr{}, false
			}
			return plainAddress(rest[1:])
		},
	},
	{table: ipRouteTable, ifIndex: 2, begins: oid.OID{0, 0, 0, 0}, column: 7},
}

// maxDefaultRoutes is more than a device spreads its traffic over.
const maxDefaultRoutes = 16

// defaultRoutes returns where the device sends what isn't for its own networks. It's the first row of each table
// that has routes, so it takes one request for each, and never the whole table, which can have a million. The first
// one with an answer is enough. A run is complete without it: whoever needs the route has to live with not knowing it.
func (r *reading) defaultRoutes() []*envelopev1.DefaultRouteRow {
	tries := r.session.tries
	r.session.tries = 2
	defer func() { r.session.tries = tries }()
	for _, t := range routeTables {
		if r.over() {
			return nil
		}
		under := t.table.entry.Append(t.ifIndex)
		vars, err := r.session.after(r.ctx, under)
		if err != nil {
			continue
		}
		var found []*envelopev1.DefaultRouteRow
		for _, v := range vars {
			if v.value.missing() || !v.oid.HasPrefix(under) || len(found) == maxDefaultRoutes {
				break
			}
			index := v.oid[len(under):]
			if r.take(index, v.value) != nil {
				return nil
			}
			n, isNumber := v.value.uint32()
			if !index.HasPrefix(t.begins) || !isNumber {
				continue
			}
			row := &envelopev1.DefaultRouteRow{IfIndex: n}
			hop, ok := netip.Addr{}, false
			if t.nextHop != nil {
				hop, ok = t.nextHop(index[len(t.begins):])
			} else if more, err := r.session.get(r.ctx, t.table.entry.Append(t.column).Append(index...)); err == nil && len(more) == 1 {
				hop, ok = more[0].value.address()
			}
			if ok && hop.Is4() && !hop.IsUnspecified() {
				row.NextHopIp = hop.AsSlice()
			}
			if vrf := r.place.vrf; vrf != nil {
				row.Vrf = proto.String(vrf.Name)
			}
			if n > 0 || row.NextHopIp != nil {
				found = append(found, row)
			}
		}
		if len(found) > 0 {
			return found
		}
	}
	return nil
}

// An address can be on several interfaces: link-local ones often are.
type addressKey struct {
	address netip.Addr
	ifIndex uint32
}

// addresses are rows in the order they were found.
type addresses struct {
	order []addressKey
	byKey map[addressKey]*envelopev1.InterfaceAddressRow
}

func (a *addresses) add(at addressKey, row *envelopev1.InterfaceAddressRow) {
	if a.byKey == nil {
		a.byKey = map[addressKey]*envelopev1.InterfaceAddressRow{}
	}
	if a.byKey[at] == nil {
		a.order = append(a.order, at)
	}
	a.byKey[at] = row
}

func (a *addresses) find(at addressKey) *envelopev1.InterfaceAddressRow { return a.byKey[at] }

func (a *addresses) has(address netip.Addr) bool {
	return slices.ContainsFunc(a.order, func(at addressKey) bool { return at.address == address })
}

// turnIfBackwards turns all of a table's IPv4 addresses around if the one where the device is read is in there from back to front:
// 192.0.2.10 as 10.2.0.192. A device can have the bytes of its addresses in the wrong order in the index of ipAddressTable. It's
// for a device that doesn't list that address as it is. Without it in there, nobody can tell.
func (a *addresses) turnIfBackwards(readAt netip.Addr) {
	if !a.has(backwards(readAt)) {
		return
	}
	var turned addresses
	for at, row := range a.rows() {
		if at.address.Is4() {
			at.address = backwards(at.address)
			row.Ip = at.address.AsSlice()
		}
		turned.add(at, row)
	}
	*a = turned
}

// backwards has the bytes of an IPv4 address in the opposite order.
func backwards(address netip.Addr) netip.Addr {
	b := address.As4()
	slices.Reverse(b[:])
	return netip.AddrFrom4(b)
}

func (a *addresses) hasIPv6() bool {
	for _, at := range a.order {
		if at.address.Is6() {
			return true
		}
	}
	return false
}

func (a *addresses) rows() func(yield func(addressKey, *envelopev1.InterfaceAddressRow) bool) {
	return func(yield func(addressKey, *envelopev1.InterfaceAddressRow) bool) {
		for _, at := range a.order {
			if !yield(at, a.byKey[at]) {
				return
			}
		}
	}
}

// typedAddresses reads IP-MIB's ipAddressTable, or Cisco's draft of it.
func (r *reading) typedAddresses(t, prefixes table) (addresses, bool) {
	var all addresses
	byIndex := map[string]*envelopev1.InterfaceAddressRow{}
	_, ok := r.each(t, 3, func(index oid.OID, v value) bool {
		ifIndex, isNumber := v.uint32()
		if !isNumber {
			return false
		}
		var matchIfIndex *uint32
		if slices.Equal(t.entry, ipAddressTable.entry) {
			matchIfIndex = &ifIndex
		}
		address, isAddress := typedAddressFor(index, r.enterprise(), matchIfIndex)
		if !isAddress {
			return false
		}
		row := &envelopev1.InterfaceAddressRow{Ip: address.AsSlice(), IfIndex: ifIndex}
		all.add(addressKey{address, ifIndex}, row)
		byIndex[key(index)] = row
		return true
	})
	if len(byIndex) == 0 {
		return all, ok
	}
	_, typeOK := r.each(t, 4, func(index oid.OID, v value) bool {
		row := byIndex[key(index)]
		return row == nil || put(&row.Type)(enum(v, envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_BROADCAST))
	})
	// The last column is the name of a row of another table, whose index ends with the length
	// of the prefix. If there's no such row, it's 0.0.
	_, prefixOK := r.each(t, 5, func(index oid.OID, v value) bool {
		row := byIndex[key(index)]
		name, isName := v.oid()
		if row == nil || !isName {
			return isName
		}
		if name.HasPrefix(prefixes.entry) {
			if length := name[len(name)-1]; int(length) <= 8*len(row.Ip) {
				row.PrefixLength = &length
			}
		}
		return true
	})
	return all, ok && typeOK && prefixOK
}

// plainAddresses reads ipAddrTable, which only has IPv4.
func (r *reading) plainAddresses() (addresses, bool) {
	var all addresses
	byIndex := map[string]*envelopev1.InterfaceAddressRow{}
	_, ok := r.each(ipAddrTable, 2, func(index oid.OID, v value) bool {
		address, isAddress := plainAddress(index)
		ifIndex, isNumber := v.uint32()
		if !isAddress || !isNumber {
			return false
		}
		row := &envelopev1.InterfaceAddressRow{Ip: address.AsSlice(), IfIndex: ifIndex}
		all.add(addressKey{address, ifIndex}, row)
		byIndex[key(index)] = row
		return true
	})
	if len(byIndex) == 0 {
		return all, ok
	}
	_, maskOK := r.each(ipAddrTable, 3, func(index oid.OID, v value) bool {
		row := byIndex[key(index)]
		length, isMask := v.mask()
		return row == nil || put(&row.PrefixLength)(length, isMask)
	})
	return all, ok && maskOK
}

// ipv6Addresses reads IPV6-MIB's ipv6AddrTable, which only old devices have.
func (r *reading) ipv6Addresses() (addresses, bool) {
	var all addresses
	byIndex := map[string]*envelopev1.InterfaceAddressRow{}
	_, ok := r.each(ipv6AddrTable, 2, func(index oid.OID, v value) bool {
		if len(index) != 17 {
			return false
		}
		address, isAddress := plainAddress(index[1:])
		length, isNumber := v.uint32()
		if !isAddress || !isNumber || length > 128 {
			return false
		}
		row := &envelopev1.InterfaceAddressRow{
			Ip: address.AsSlice(), IfIndex: index[0], PrefixLength: &length,
			Type: envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_UNICAST.Enum(),
		}
		all.add(addressKey{address, index[0]}, row)
		byIndex[key(index)] = row
		return true
	})
	if len(byIndex) == 0 {
		return all, ok
	}
	_, anycastOK := r.each(ipv6AddrTable, 4, func(index oid.OID, v value) bool {
		isTrue, isNumber := v.uint32() // 1 is true and 2 is false
		if row := byIndex[key(index)]; row != nil && isTrue == 1 {
			row.Type = envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_ANYCAST.Enum()
		}
		return isNumber
	})
	return all, ok && anycastOK
}
