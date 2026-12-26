package snmp

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// indexed spells an address the way an index does.
func indexed(ip string) string {
	var b []byte
	for _, part := range strings.Split(ip, ":") {
		if len(part) == 4 {
			var n uint16
			_, _ = fmt.Sscanf(part, "%x", &n)
			b = append(b, byte(n>>8), byte(n))
		}
	}
	return dotted(b)
}

const (
	hostA = "2001:0db8:0000:0000:0000:0000:0000:000a"
	hostB = "2001:0db8:0000:0000:0000:0000:0000:000b"
	link  = "fe80:0000:0000:0000:0000:0000:0000:000a"
)

type (
	columns = snmptest.Columns
	view    = snmptest.View
)

var macA, macB = snmptest.MAC("02:00:5e:00:00:0a"), snmptest.MAC("02:00:5e:00:00:0b")

// Each case is a corner that the walks in the fixture bank don't have. want is what text
// prints below the first line, without the indentation.
func TestTables(t *testing.T) {
	t.Parallel()
	row := func(v *view, t table, index string, c columns) { v.Row(t.entry.String(), index, c) }
	for name, test := range map[string]struct {
		method envelopev1.Method
		serve  func(*view)
		want   string
	}{
		"neighbors: a real cache behind loopback entries": {neighbors, func(v *view) {
			row(v, ipNetToMediaTable, "1.127.0.0.1", columns{2: macA})
			row(v, ipNetToPhysicalTable, "7.1.4.192.0.2.10", columns{4: macA, 6: snmptest.Int(3)})
		}, `entries:
ip=192.0.2.10 mac=02:00:5e:00:00:0a if_index=7 type=DYNAMIC table=IP_NET_TO_PHYSICAL`},
		"neighbors: loopback entries and nothing behind them": {neighbors, func(v *view) {
			row(v, ipNetToMediaTable, "1.127.0.0.1", columns{2: macA})
		}, `entries:
ip=127.0.0.1 mac=02:00:5e:00:00:0a if_index=1 table=IP_NET_TO_MEDIA`},
		"neighbors: the oldest table, for loopback": {neighbors, func(v *view) {
			row(v, atTable, "1.1.127.0.0.1", columns{2: macA})
			row(v, ipNetToPhysicalTable, "7.1.4.192.0.2.10", columns{4: macB})
		}, `entries:
ip=192.0.2.10 mac=02:00:5e:00:00:0b if_index=7 table=IP_NET_TO_PHYSICAL`},
		"neighbors: the old table before the new one": {neighbors, func(v *view) {
			row(v, ipNetToMediaTable, "7.192.0.2.10", columns{2: macA, 4: snmptest.Int(4)})
			row(v, atTable, "7.1.192.0.2.11", columns{2: macA})
			row(v, ipNetToPhysicalTable, "7.1.4.192.0.2.12", columns{4: macA})
		}, `entries:
ip=192.0.2.10 mac=02:00:5e:00:00:0a if_index=7 type=STATIC table=IP_NET_TO_MEDIA`},
		"neighbors: the oldest table before the new one": {neighbors, func(v *view) {
			row(v, atTable, "7.1.192.0.2.11", columns{2: macA})
			row(v, ipNetToPhysicalTable, "7.1.4.192.0.2.12", columns{4: macA})
		}, `entries:
ip=192.0.2.11 mac=02:00:5e:00:00:0a if_index=7 table=AT`},
		"neighbors: Cisco's table when the new one only has IPv4": {neighbors, func(v *view) {
			row(v, ipNetToPhysicalTable, "7.1.4.192.0.2.12", columns{4: macA})
			row(v, cInetNetToMediaTable, "8.2.16."+indexed(hostA), columns{3: macA, 5: snmptest.Int(5)})
			row(v, ipv6NetToMediaTable, "9."+indexed(hostB), columns{2: macB})
		}, `entries:
ip=192.0.2.12 mac=02:00:5e:00:00:0a if_index=7 table=IP_NET_TO_PHYSICAL
ip=2001:db8::a mac=02:00:5e:00:00:0a if_index=8 type=LOCAL table=C_INET_NET_TO_MEDIA`},
		"neighbors: the old IPv6 table, which numbers types in its own way": {neighbors, func(v *view) {
			row(v, ipv6NetToMediaTable, "9."+indexed(hostA), columns{2: macA, 3: snmptest.Int(2)})
			row(v, ipv6NetToMediaTable, "9.16."+indexed(hostB), columns{2: macB, 3: snmptest.Int(4)})
		}, `entries:
ip=2001:db8::b mac=02:00:5e:00:00:0b if_index=9 type=LOCAL table=IPV6_NET_TO_MEDIA
ip=2001:db8::a mac=02:00:5e:00:00:0a if_index=9 type=DYNAMIC table=IPV6_NET_TO_MEDIA`},
		"neighbors: indexes without a length, and with a zone": {neighbors, func(v *view) {
			row(v, ipNetToPhysicalTable, "7.1.192.0.2.12", columns{4: macA})
			row(v, ipNetToPhysicalTable, "7.2."+indexed(hostA), columns{4: macA})
			row(v, ipNetToPhysicalTable, "7.4.20."+indexed(link)+".0.0.0.7", columns{4: macA})
		}, `entries:
ip=192.0.2.12 mac=02:00:5e:00:00:0a if_index=7 table=IP_NET_TO_PHYSICAL
ip=2001:db8::a mac=02:00:5e:00:00:0a if_index=7 table=IP_NET_TO_PHYSICAL
ip=fe80::a mac=02:00:5e:00:00:0a if_index=7 table=IP_NET_TO_PHYSICAL`},
		"neighbors: nonsense": {neighbors, func(v *view) {
			row(v, ipNetToMediaTable, "7.192.0.2.10", columns{2: macA, 4: snmptest.Int(9)})
			row(v, ipNetToMediaTable, "7.192.0.2.300", columns{2: macA})
			row(v, ipNetToMediaTable, "7.192.0.2.11", columns{2: snmptest.Int(5)})
			row(v, ipNetToMediaTable, "7.192.0.2.12", columns{2: snmptest.Bytes(1, 2, 3, 4, 5, 6, 7, 8)})
		}, `! code=BAD_ANSWER message="left out 3 values that make no sense" subject="ipNetToMediaTable"
entries:
ip=192.0.2.10 mac=02:00:5e:00:00:0a if_index=7 table=IP_NET_TO_MEDIA`},

		"addresses: both tables, and a mask with holes": {addrs, func(v *view) {
			row(v, ipAddressTable, "1.4.192.0.2.1", columns{3: snmptest.Int(3), 4: snmptest.Int(1), 5: snmptest.OID("0.0")})
			row(v, ipAddrTable, "192.0.2.1", columns{2: snmptest.Int(3), 3: snmptest.IP("255.255.255.0")})
			row(v, ipAddrTable, "198.51.100.1", columns{2: snmptest.Int(4), 3: snmptest.IP("255.0.255.0")})
			row(v, ipAddrTable, "203.0.113.1", columns{2: snmptest.Int(5), 3: snmptest.IP("0.0.0.0")})
		}, `! code=BAD_ANSWER message="left out 1 values that make no sense" subject="ipAddrTable"
addresses:
ip=192.0.2.1 if_index=3 prefix_length=24 type=UNICAST
ip=198.51.100.1 if_index=4
ip=203.0.113.1 if_index=5 prefix_length=0`},
		"addresses: backwards": {addrs, func(v *view) { // the device is read at 192.0.2.1
			row(v, ipAddressTable, "1.4.1.2.0.192", columns{3: snmptest.Int(3), 4: snmptest.Int(1), 5: snmptest.OID(ipAddressPrefixTable.entry.String() + ".5.3.1.4.0.2.0.192.24")})
			row(v, ipAddressTable, "1.4.7.100.51.198", columns{3: snmptest.Int(4), 4: snmptest.Int(1), 5: snmptest.OID("0.0")})
			row(v, ipAddressTable, "1.4.1.0.0.127", columns{3: snmptest.Int(5), 4: snmptest.Int(1), 5: snmptest.OID("0.0")})
			row(v, ipAddressTable, "2.16."+indexed(hostA), columns{3: snmptest.Int(3), 4: snmptest.Int(1), 5: snmptest.OID("0.0")})
		}, `addresses:
ip=127.0.0.1 if_index=5 type=UNICAST
ip=192.0.2.1 if_index=3 prefix_length=24 type=UNICAST
ip=198.51.100.7 if_index=4 type=UNICAST
ip=2001:db8::a if_index=3 type=UNICAST`},
		"addresses: backwards in one table, and right in the other": {addrs, func(v *view) {
			row(v, ipAddressTable, "1.4.1.2.0.192", columns{3: snmptest.Int(3), 4: snmptest.Int(1)})
			row(v, ipAddrTable, "198.51.100.7", columns{2: snmptest.Int(4), 3: snmptest.IP("255.255.255.0")})
		}, `addresses:
ip=192.0.2.1 if_index=3 type=UNICAST
ip=198.51.100.7 if_index=4 prefix_length=24`},
		"addresses: the one where it's read, in both orders": {addrs, func(v *view) {
			row(v, ipAddressTable, "1.4.1.2.0.192", columns{3: snmptest.Int(3), 4: snmptest.Int(1)})
			row(v, ipAddressTable, "1.4.7.100.51.198", columns{3: snmptest.Int(4), 4: snmptest.Int(1)})
			row(v, ipAddrTable, "192.0.2.1", columns{2: snmptest.Int(5), 3: snmptest.IP("255.255.255.0")})
		}, `addresses:
ip=1.2.0.192 if_index=3 type=UNICAST
ip=7.100.51.198 if_index=4 type=UNICAST
ip=192.0.2.1 if_index=5 prefix_length=24`},
		"addresses: without the one where it's read, in either order": {addrs, func(v *view) {
			row(v, ipAddressTable, "1.4.7.100.51.198", columns{3: snmptest.Int(4), 4: snmptest.Int(1)})
		}, `addresses:
ip=7.100.51.198 if_index=4 type=UNICAST`},
		"addresses: Cisco's table": {addrs, func(v *view) {
			row(v, ipAddrTable, "192.0.2.1", columns{2: snmptest.Int(3), 3: snmptest.IP("255.255.255.0")})
			row(v, cIpAddressTable, "2.16."+indexed(hostA), columns{
				3: snmptest.Int(3), 4: snmptest.Int(1),
				5: snmptest.OID(cIpAddressPrefixTable.entry.String() + ".5.3.2.16." + indexed(hostA) + ".64"),
			})
		}, `addresses:
ip=192.0.2.1 if_index=3 prefix_length=24
ip=2001:db8::a if_index=3 prefix_length=64 type=UNICAST`},
		"addresses: the old IPv6 table": {addrs, func(v *view) {
			row(v, ipv6AddrTable, "3."+indexed(hostA), columns{2: snmptest.Int(64), 4: snmptest.Int(2)})
			row(v, ipv6AddrTable, "4."+indexed(hostB), columns{2: snmptest.Int(128), 4: snmptest.Int(1)})
		}, `addresses:
ip=2001:db8::a if_index=3 prefix_length=64 type=UNICAST
ip=2001:db8::b if_index=4 prefix_length=128 type=ANYCAST`},

		"interfaces: speeds": {interfaces, func(v *view) {
			row(v, ifTable, "1", columns{5: snmptest.Gauge(64000)})
			row(v, ifXTable, "1", columns{15: snmptest.Gauge(0)})
			row(v, ifTable, "2", columns{5: snmptest.Gauge(4294967295)})
			row(v, ifTable, "3", columns{5: snmptest.Gauge(4294967295)})
			row(v, ifXTable, "3", columns{15: snmptest.Gauge(400000)})
			row(v, ifTable, "4", columns{5: snmptest.Gauge(0)})
			row(v, ifXTable, "5", columns{1: snmptest.Str("only here"), 15: snmptest.Gauge(10)})
			row(v, ifTable, "6", columns{4: snmptest.Int(-1), 6: snmptest.Bytes(1, 2, 3, 4, 5, 6, 7, 8), 7: snmptest.Int(0)})
			row(v, dot3adAggPortTable, "1", columns{13: snmptest.Int(0)})
			row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
			row(v, dot1qVlanStaticTable, "1", columns{1: snmptest.Str("one\x00")})
		}, `! code=BAD_ANSWER message="left out 2 values that make no sense" subject="ifTable"
interfaces:
if_index=1 speed_bps=64000
if_index=2
if_index=3 speed_bps=400000000000
if_index=4 speed_bps=0
if_index=5 if_name="only here" speed_bps=10000000
if_index=6
bridge_ports:
bridge_port=1 if_index=1
vlans:
vlan_id=1 name="one"`},
		"interfaces: LAGs from the stack, and VLANs that aren't": {interfaces, func(v *view) {
			for i, kind := range []int64{6, 6, 6, 161, 136} {
				row(v, ifTable, fmt.Sprint(i+1), columns{3: snmptest.Int(kind)})
			}
			for _, pair := range []string{"0.4", "4.1", "4.2", "5.3", "1.0"} {
				row(v, ifStackTable, pair, columns{3: snmptest.Int(1)})
			}
			row(v, ifStackTable, "4.3", columns{3: snmptest.Int(2)}) // not in service
			row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
			row(v, dot1dBasePortTable, "2", columns{2: snmptest.Int(0)})
			row(v, dot1qPortVlanTable, "1", columns{1: snmptest.Gauge(0)})
			row(v, dot1qPortVlanTable, "9", columns{1: snmptest.Gauge(9)})
			row(v, dot1qVlanCurrentTable, "0.7", columns{4: snmptest.Bytes(0xc0), 5: snmptest.Bytes(0x60)})
			row(v, dot1qVlanCurrentTable, "0.5000", columns{4: snmptest.Bytes(0xff)})
			row(v, dot1qVlanStaticTable, "8", columns{1: snmptest.Str("only configured"), 2: snmptest.Bytes(0xff)})
		}, `interfaces:
if_index=1 if_type=6
if_index=2 if_type=6
if_index=3 if_type=6
if_index=4 if_type=161
if_index=5 if_type=136
stack:
higher_if_index=4 lower_if_index=1
higher_if_index=4 lower_if_index=2
higher_if_index=5 lower_if_index=3
lag_members:
port_if_index=1 lag_if_index=4
port_if_index=2 lag_if_index=4
bridge_ports:
bridge_port=1 if_index=1
vlans:
vlan_id=7 ports={egress_bridge_ports=[1 2] untagged_bridge_ports=[2]}
vlan_id=8 name="only configured"`},
		"interfaces: a port that is its own LAG": {interfaces, func(v *view) {
			row(v, ifTable, "1", columns{3: snmptest.Int(6)})
			row(v, dot3adAggPortTable, "1", columns{13: snmptest.Int(1)})
			row(v, dot3adAggPortTable, "2", columns{13: snmptest.Int(60)})
			row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
			row(v, dot1qVlanStaticTable, "1", columns{1: snmptest.Str("")})
		}, `interfaces:
if_index=1 if_type=6
lag_members:
port_if_index=2 lag_if_index=60
bridge_ports:
bridge_port=1 if_index=1
vlans:
vlan_id=1 name=""`},

		"fdb: a bridge that hasn't seen anyone": {fdb, func(v *view) {
			row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		}, `bridge_ports:
bridge_port=1 if_index=1
table=BRIDGE`},
		"fdb: VLANs that share an ID, and a device that has both tables": {fdb, func(v *view) {
			row(v, dot1qTpFdbTable, "3.2.0.94.0.0.10", columns{2: snmptest.Int(1)})
			row(v, dot1dTpFdbTable, "2.0.94.0.0.10", columns{2: snmptest.Int(1)})
			row(v, dot1qVlanCurrentTable, "0.20", columns{3: snmptest.Gauge(3)})
			row(v, dot1qVlanCurrentTable, "0.30", columns{3: snmptest.Gauge(3)})
		}, `entries:
mac=02:00:5e:00:00:0a fdb_id=3 bridge_port=1
vlans:
fdb_id=3 vlan_id=20
fdb_id=3 vlan_id=30
table=Q_BRIDGE`},
		"fdb: IDs without VLANs": {fdb, func(v *view) {
			row(v, dot1qTpFdbTable, "3.2.0.94.0.0.10", columns{2: snmptest.Int(1), 3: snmptest.Int(7)})
			row(v, dot1qTpFdbTable, "3.2.0.94.0.0", columns{2: snmptest.Int(1)})
		}, `! code=UNSUPPORTED message="the device doesn't have this table" subject="dot1qVlanCurrentTable"
! code=BAD_ANSWER message="left out 2 values that make no sense" subject="dot1qTpFdbTable"
entries:
mac=02:00:5e:00:00:0a fdb_id=3 bridge_port=1
table=Q_BRIDGE`},

		"lldp: spelled out, cut off and left out": {lldp, func(v *view) {
			row(v, lldpRemTable, "0.1.1", columns{4: snmptest.Int(4), 5: snmptest.Str("02:00:5e:00:00:0a"), 6: snmptest.Int(7), 7: snmptest.Str("p1\x00")})
			row(v, lldpRemTable, "0.2.1", columns{4: snmptest.Int(4), 5: snmptest.Str("not an address"), 6: snmptest.Int(7), 7: snmptest.Str("p2")})
			row(v, lldpRemTable, "0.3.1", columns{4: snmptest.Int(7), 5: snmptest.Str("no port")})
			row(v, lldpRemTable, "0.4.1", columns{4: snmptest.Int(7), 5: snmptest.Str("c"), 6: snmptest.Int(7), 7: snmptest.Str("p"), 11: snmptest.Str(""), 12: snmptest.Str("")})
			row(v, lldpRemManAddrTable, "0.1.1.1.192.0.2.10", columns{3: snmptest.Int(2), 4: snmptest.Int(5)}) // no length
			row(v, lldpRemManAddrTable, "0.1.1.6.6.2.0.94.0.0.10", columns{3: snmptest.Int(1)})                // a MAC address
			row(v, lldpRemManAddrTable, "0.2.1.1.4.192.0.2.11", columns{3: snmptest.Int(1)})
		}, `! code=BAD_ANSWER message="left out 2 values that make no sense" subject="lldpRemTable"
neighbors:
local_port_num=1 remote_index=1 system={chassis_id={subtype=MAC_ADDRESS value=0x02005e00000a} port_id={subtype=LOCAL value="p1"} management_addresses=[{ip=192.0.2.10 if_index=5}]}
local_port_num=4 remote_index=1 system={chassis_id={subtype=LOCAL value="c"} port_id={subtype=LOCAL value="p"}}`},
		"lldp: capabilities the wrong way round": {lldp, func(v *view) {
			neighbor := func(at, id string, supported, enabled snmptest.Value) {
				row(v, lldpRemTable, at, columns{4: snmptest.Int(7), 5: snmptest.Str(id), 6: snmptest.Int(7), 7: snmptest.Str("p"), 11: supported, 12: enabled})
			}
			neighbor("0.1.1", "switch", snmptest.Bytes(0, 0x20), snmptest.Bytes(0, 0x20))
			neighbor("0.2.1", "access point", snmptest.Bytes(0, 0x38), snmptest.Bytes(0, 0x30))
			neighbor("0.3.1", "switch with VLANs", snmptest.Bytes(0x80, 0x28), snmptest.Bytes(0x80, 0x20))
			neighbor("0.4.1", "says nothing", snmptest.Bytes(0, 0), snmptest.Str(""))
		}, `neighbors:
local_port_num=1 remote_index=1 system={chassis_id={subtype=LOCAL value="switch"} port_id={subtype=LOCAL value="p"} capabilities={supported=[BRIDGE] enabled=[BRIDGE]}}
local_port_num=2 remote_index=1 system={chassis_id={subtype=LOCAL value="access point"} port_id={subtype=LOCAL value="p"} capabilities={supported=[BRIDGE WLAN_ACCESS_POINT ROUTER] enabled=[BRIDGE WLAN_ACCESS_POINT]}}
local_port_num=3 remote_index=1 system={chassis_id={subtype=LOCAL value="switch with VLANs"} port_id={subtype=LOCAL value="p"} capabilities={supported=[BRIDGE ROUTER C_VLAN] enabled=[BRIDGE C_VLAN]}}
local_port_num=4 remote_index=1 system={chassis_id={subtype=LOCAL value="says nothing"} port_id={subtype=LOCAL value="p"} capabilities={}}`},
		"lldp: a two-port MAC relay among others": {lldp, func(v *view) {
			neighbor := func(at, id string, enabled snmptest.Value) {
				row(v, lldpRemTable, at, columns{4: snmptest.Int(7), 5: snmptest.Str(id), 6: snmptest.Int(7), 7: snmptest.Str("p"), 12: enabled})
			}
			neighbor("0.1.1", "relay", snmptest.Bytes(0, 0x20))
			neighbor("0.2.1", "switch", snmptest.Bytes(0x20, 0))
		}, `neighbors:
local_port_num=1 remote_index=1 system={chassis_id={subtype=LOCAL value="relay"} port_id={subtype=LOCAL value="p"} capabilities={enabled=[TWO_PORT_MAC_RELAY]}}
local_port_num=2 remote_index=1 system={chassis_id={subtype=LOCAL value="switch"} port_id={subtype=LOCAL value="p"} capabilities={enabled=[BRIDGE]}}`},
		"lldp: nobody there": {lldp, func(v *view) {
			row(v, lldpLocPortTable, "1", columns{2: snmptest.Int(7), 3: snmptest.Str("1")})
			row(v, lldpLocPortTable, "2", columns{4: snmptest.Str("no ID")})
		}, `local_ports:
local_port_num=1 port_id={subtype=LOCAL value="1"}
local_port_num=2 port_description="no ID"`},

		"cdp": {cdp, func(v *view) {
			row(v, cdpCacheTable, "1.4", columns{
				3: snmptest.Int(1), 4: snmptest.Bytes(192, 0, 2, 20), 5: snmptest.Str("phone-1.2.3"), 6: snmptest.Str("phone-20"), 7: snmptest.Str("Port 1"),
				8: snmptest.Str("Example IP Phone"), 9: snmptest.Bytes(0, 0, 0, 0x90), 11: snmptest.Int(30),
				19: snmptest.Int(20), 20: snmptest.Bytes(0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xa), 21: snmptest.Int(1), 22: snmptest.Bytes(0, 0, 0, 0),
			})
			row(v, cdpCacheTable, "2.9", columns{3: snmptest.Int(65535), 4: snmptest.Str(""), 6: snmptest.Str("quiet"), 9: snmptest.Str(""), 11: snmptest.Int(0)})
			row(v, cdpInterfaceTable, "1", columns{6: snmptest.Str("Gi1/0/1")})
		}, `neighbors:
local_if_index=1 device_index=4 system={device_id="phone-20" port_id="Port 1" platform="Example IP Phone" version="phone-1.2.3" capabilities={capabilities=[HOST PHONE]} ips=[192.0.2.20] management_ips=[2001:db8::a] native_vlan_id=30}
local_if_index=2 device_index=9 system={device_id="quiet"}
local_ports:
local_if_index=1 name="Gi1/0/1"`},
		"cdp: not there": {cdp, func(*view) {}, `! code=UNSUPPORTED message="the device doesn't have this table" subject="cdpCacheTable"`},

		"system: hidden": {systemInfo, func(*view) {}, `! code=UNSUPPORTED message="the device doesn't have this table" subject="system"`},
		"system: text that isn't": {systemInfo, func(v *view) {
			v.Set("1.3.6.1.2.1.1.1.0", snmptest.Bytes('a', 0xff, 0, 'b', 0, 0)).Set("1.3.6.1.2.1.1.2.0", snmptest.Int(1)).Set("1.3.6.1.2.1.1.5.0", snmptest.Str(""))
		}, `! code=BAD_ANSWER message="left out 1 values that make no sense" subject="system"
sys_descr="a` + "\uFFFD\uFFFD" + `b"
sys_name=""`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				test.serve(v)
				chunk := readOne(t, testDevice(), testAgent(t, map[string]*view{"": v}), test.method)
				if !chunk.Header.Complete {
					t.Errorf("it's incomplete")
				}
				var got []string
				for _, line := range strings.Split(strings.TrimSpace(text(chunk)), "\n")[1:] {
					if line = strings.TrimSpace(line); !strings.HasPrefix(line, "up_time") {
						got = append(got, line)
					}
				}
				if diff := cmp.Diff(strings.Split(test.want, "\n"), got); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
			})
		})
	}
}

// Devices that list rows out of order are read to the end, and ones that never end aren't.
func TestOrderDoesNotMatter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
		column := ifTable.entry.String() + ".2."
		for i := range 6 {
			v.Set(column+fmt.Sprint(i+1), snmptest.Str("port"))
		}
		// 1, 5, 6, 2, 3, 4 and then the next column.
		v.Set(ifTable.entry.String()+".3.1", snmptest.Int(6))
		v.Jump(column+"1", column+"5").Jump(column+"6", column+"2").Jump(column+"4", ifTable.entry.String()+".3.1")
		chunk := readOne(t, testDevice(), testAgent(t, map[string]*view{"": v}), interfaces)
		if n := len(chunk.GetSnmpInterfaces().Interfaces); n != 6 || !chunk.Header.Complete {
			t.Errorf("%d interfaces, with %v", n, chunk.Header.Errors)
		}
	})
}

func TestTypedAddress(t *testing.T) {
	t.Parallel()
	for index, want := range map[string]string{
		"1.4.192.0.2.1": "192.0.2.1", "1.192.0.2.1": "192.0.2.1", "3.8.192.0.2.1.0.0.0.7": "192.0.2.1",
		"2.16." + indexed(hostA): "2001:db8::a", "2." + indexed(hostA): "2001:db8::a", "4.20." + indexed(link) + ".0.0.0.1": "fe80::a",
		"": "", "1": "", "1.4": "", "1.5.192.0.2.1": "", "9.4.192.0.2.1": "", "1.4.192.0.2.256": "",
		"2.16.0.0.0.0.0.0.0.0.0.0.255.255.192.0.2.1": "", // the contract has another form for it
	} {
		got, ok := typedAddress(oid.MustParse(index))
		if ok != (want != "") || ok && got.String() != want {
			t.Errorf("%q is %v, %v", index, got, ok)
		}
	}
}
