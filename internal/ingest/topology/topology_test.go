package topology

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/identity"
)

var start = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

func at(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }

func hw(n int) identity.MAC { return identity.MAC{0, 0, 0x5e, 0, 0x53, byte(n)} }

func example(t *testing.T, name string) *envelopev1.SnapshotChunk {
	t.Helper()
	b, err := fixtures.Read("contracts/snapshots/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var env envelopev1.Envelope
	if err := protojson.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	return env.GetSnapshot()
}

func eth(index uint32, name string) *envelopev1.InterfaceRow {
	return &envelopev1.InterfaceRow{IfIndex: index, IfName: &name, IfType: proto.Uint32(typeEthernet)}
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if g, w := fmt.Sprintf("%+v", got), fmt.Sprintf("%+v", want); g != w {
		t.Errorf("%s: got\n  %s\nwant\n  %s", what, g, w)
	}
}

// ---------------------------------------------------------------- ports

func TestPortsGoByAStableName(t *testing.T) {
	t.Parallel()
	row := func(index uint32, name, descr string) *envelopev1.InterfaceRow {
		return &envelopev1.InterfaceRow{IfIndex: index, IfName: &name, IfDescr: &descr}
	}
	for what, c := range map[string]struct {
		rows []*envelopev1.InterfaceRow
		want []string
	}{
		"names":                         {[]*envelopev1.InterfaceRow{row(2, "0/2", "Port 2"), row(1, "0/1", "Port 1")}, []string{"0/1", "0/2"}},
		"no names":                      {[]*envelopev1.InterfaceRow{row(1, "", "Port 1"), row(2, "", "Port 2")}, []string{"Port 1", "Port 2"}},
		"one name for all":              {[]*envelopev1.InterfaceRow{row(1, "port", "Port 1"), row(2, "port", "Port 2")}, []string{"Port 1", "Port 2"}},
		"nothing to tell them apart":    {[]*envelopev1.InterfaceRow{row(1, "port", "Port"), row(2, "port", "Port")}, []string{"#1", "#2"}},
		"a description that's a name":   {[]*envelopev1.InterfaceRow{row(1, "a", "x"), row(2, "", "a")}, []string{"a", "#2"}},
		"a name that looks like ours":   {[]*envelopev1.InterfaceRow{row(1, "#2", "x"), row(2, "", "")}, []string{"#2", "#2'"}},
		"the same interface twice over": {[]*envelopev1.InterfaceRow{row(1, "a", "x"), row(1, "a", "x")}, []string{"a"}},
	} {
		var got []string
		for _, p := range ReadPorts(&envelopev1.SnmpInterfacesRows{Interfaces: c.rows}).List {
			got = append(got, p.Name)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}

func TestLAGs(t *testing.T) {
	t.Parallel()
	lag := func(index uint32, name string, kind uint32) *envelopev1.InterfaceRow {
		return &envelopev1.InterfaceRow{IfIndex: index, IfName: &name, IfType: &kind}
	}
	rows := func() *envelopev1.SnmpInterfacesRows {
		return &envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{
			eth(1, "p1"), eth(2, "p2"), eth(3, "p3"), eth(4, "p4"), lag(50, "lag1", typeLAG), lag(51, "lag2", typeLAG), lag(60, "vlan30", 53+1),
		}}
	}
	members := func(r *envelopev1.SnmpInterfacesRows) string {
		var out []string
		for _, p := range ReadPorts(r).List {
			if p.LAG != "" {
				out = append(out, p.Name+" in "+p.LAG)
			}
		}
		return strings.Join(out, ", ")
	}
	r := rows()
	r.LagMembers = []*envelopev1.LagMemberRow{{PortIfIndex: 2, LagIfIndex: 50}, {PortIfIndex: 1, LagIfIndex: 50}, {PortIfIndex: 9, LagIfIndex: 50}}
	same(t, "the LAG table", members(r), "p1 in lag1, p2 in lag1")
	// The device says who's in which LAG, so how things are stacked doesn't matter for that one.
	r.Stack = []*envelopev1.InterfaceStackRow{{HigherIfIndex: 50, LowerIfIndex: 3}, {HigherIfIndex: 51, LowerIfIndex: 4}, {HigherIfIndex: 60, LowerIfIndex: 3}}
	same(t, "the LAG table, and another LAG in the stack", members(r), "p1 in lag1, p2 in lag1, p4 in lag2")
	r.LagMembers = nil
	same(t, "only the stack", members(r), "p3 in lag1, p4 in lag2")
	r.LagMembers = []*envelopev1.LagMemberRow{{PortIfIndex: 50, LagIfIndex: 51}, {PortIfIndex: 51, LagIfIndex: 50}}
	r.Stack = nil
	if got := members(r); strings.Contains(got, "lag1 in lag2") && strings.Contains(got, "lag2 in lag1") {
		t.Errorf("two LAGs are in each other: %s", got)
	}
}

func TestVLANsOnPorts(t *testing.T) {
	t.Parallel()
	rows := &envelopev1.SnmpInterfacesRows{
		Interfaces:  []*envelopev1.InterfaceRow{eth(101, "p1"), eth(102, "p2"), eth(103, "p3")},
		BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 101, Pvid: proto.Uint32(30)}, {BridgePort: 2, IfIndex: 102}},
		Vlans: []*envelopev1.VlanRow{
			{VlanId: 40, Name: proto.String("voice"), Ports: &envelopev1.VlanPorts{EgressBridgePorts: []uint32{1, 2, 77}}},
			{VlanId: 30, Name: proto.String("desks"), Ports: &envelopev1.VlanPorts{EgressBridgePorts: []uint32{1}, UntaggedBridgePorts: []uint32{1}, EgressIfIndexes: []uint32{103}, UntaggedIfIndexes: []uint32{103}}},
			{VlanId: 5000},
		},
	}
	p := ReadPorts(rows)
	same(t, "the VLANs", p.VLANs, []VLAN{{30, "desks"}, {40, "voice"}})
	var got []string
	for _, x := range p.List {
		got = append(got, fmt.Sprintf("%s pvid=%d untagged=%v tagged=%v", x.Name, x.PVID, x.Untagged, x.Tagged))
	}
	same(t, "the ports", got, []string{"p1 pvid=30 untagged=[30] tagged=[40]", "p2 pvid=0 untagged=[] tagged=[40]", "p3 pvid=0 untagged=[30] tagged=[]"})

	mlag := ReadPorts(example(t, "snmp_interfaces_mlag.json").GetSnmpInterfaces())
	if x := mlag.ByIndex(1003); x == nil || x.MLAG != 7 || !slices.Equal(x.Tagged, []uint32{30}) || len(mlag.MLAGPeers) != 1 {
		t.Errorf("the example's shared port is %+v, and the peers are %+v", x, mlag.MLAGPeers)
	}
}

// ---------------------------------------------------------------- neighbors

func TestNeighborsFromExamples(t *testing.T) {
	t.Parallel()
	device := example(t, "snmp_interfaces.json").GetSnmpInterfaces()
	ports := ReadPorts(device)
	list := ReadNeighbors(example(t, "snmp_lldp.json").GetSnmpLldp(), example(t, "snmp_cdp.json").GetSnmpCdp(), ports, device)
	if len(list) == 0 {
		t.Fatal("the examples have no neighbors on ports that they know")
	}
	for _, n := range list {
		if n.ID == "" || !slices.ContainsFunc(ports.List, func(p Port) bool { return p.Name == n.Port }) || !slices.IsSorted(n.Capabilities) {
			t.Errorf("a neighbor is %+v", n)
		}
	}
	if !slices.IsSortedFunc(list, compareNeighbors) {
		t.Error("they aren't in order")
	}
}

func lldp(port uint32, chassis identity.MAC, name string, caps ...envelopev1.LldpCapability) *envelopev1.LldpNeighborRow {
	return &envelopev1.LldpNeighborRow{LocalPortNum: port, System: &envelopev1.LldpSystem{
		ChassisId:    &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: chassis[:]},
		PortId:       &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("p9")},
		SystemName:   &name,
		Capabilities: &envelopev1.LldpCapabilities{Supported: caps},
	}}
}

func TestLLDPAndCDPSayTheSame(t *testing.T) {
	t.Parallel()
	device := &envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{eth(1, "Gi0/1"), eth(2, "Gi0/2")}}
	ports := ReadPorts(device)
	l := &envelopev1.SnmpLldpRows{Neighbors: []*envelopev1.LldpNeighborRow{
		lldp(1, hw(1), "phone-20\x00", envelopev1.LldpCapability_LLDP_CAPABILITY_TELEPHONE, envelopev1.LldpCapability_LLDP_CAPABILITY_BRIDGE),
		lldp(9, hw(2), "on a port that doesn't exist"),
	}}
	c := &envelopev1.SnmpCdpRows{
		Neighbors: []*envelopev1.CdpNeighborRow{{LocalIfIndex: 1, System: &envelopev1.CdpSystem{
			DeviceId: "core-1.example.com(ABC123)", PortId: proto.String("Gi1/0/1"), Platform: proto.String("Example 9000"),
			Capabilities: &envelopev1.CdpCapabilities{Capabilities: []envelopev1.CdpCapability{envelopev1.CdpCapability_CDP_CAPABILITY_SWITCH, envelopev1.CdpCapability_CDP_CAPABILITY_ROUTER}},
			Ips:          [][]byte{{192, 0, 2, 1}},
		}}},
		// The name is right, and the number isn't.
		LocalPorts: []*envelopev1.CdpLocalPortRow{{LocalIfIndex: 1, Name: proto.String("Gi0/2")}},
	}
	var got []string
	for _, n := range ReadNeighbors(l, c, ports, device) {
		got = append(got, fmt.Sprintf("%s %s %q %v at %v, its %s", n.Port, n.Protocol, n.Name, n.Capabilities, n.Addresses, n.RemotePort))
	}
	same(t, "the neighbors", strings.Join(got, "\n"), strings.Join([]string{
		`Gi0/1 lldp "phone-20" [bridge telephone] at [], its p9`,
		`Gi0/2 cdp "core-1.example.com" [bridge router] at [192.0.2.1], its Gi1/0/1`,
	}, "\n"))
}

// What an eye hears on its own cable reads like what a switch hears, but for the port.
func TestNeighborOfAnEye(t *testing.T) {
	t.Parallel()
	row := lldp(1, hw(1), "phone-20", envelopev1.LldpCapability_LLDP_CAPABILITY_TELEPHONE)
	n := FromLLDP("", row.System)
	if n.Protocol != LLDP || n.Port != "" || n.ID != hw(1).String() || n.MAC != hw(1) || n.Name != "phone-20" || !slices.Equal(n.Capabilities, []string{"telephone"}) {
		t.Errorf("over LLDP: %+v", n)
	}
	n = FromCDP("", &envelopev1.CdpSystem{DeviceId: "phone-20", Capabilities: &envelopev1.CdpCapabilities{Capabilities: []envelopev1.CdpCapability{envelopev1.CdpCapability_CDP_CAPABILITY_PHONE}}})
	if n.Protocol != CDP || n.Port != "" || n.ID != "phone-20" || !n.MAC.IsZero() || n.Name != "phone-20" || !slices.Equal(n.Capabilities, []string{"telephone"}) {
		t.Errorf("over CDP: %+v", n)
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr
	at := func(s string) identity.AddrKey { return identity.AddrKey{Space: "lan", IP: ip(s)} }
	r := NewResolver([]Identity{
		{Device: "core", Name: "core-1.example.com", MACs: []identity.MAC{hw(1), hw(9)}, Addresses: []identity.AddrKey{at("192.0.2.1"), at("192.0.2.9")}, Spaces: []identity.SpaceID{"lan"}, Ports: []Port{
			{Name: "1/1", Description: "Ethernet 1/1", IfIndex: 1001, Type: typeEthernet, MAC: hw(1)}, {Name: "1/2", Alias: "to access", IfIndex: 1002, Type: typeEthernet, MAC: hw(9)},
		}},
		{Device: "access", Name: "access-1", MACs: []identity.MAC{hw(2), hw(9)}, Addresses: []identity.AddrKey{at("192.0.2.2")}, Spaces: []identity.SpaceID{"lan"}},
		{Device: "spare-a", Name: "switch"}, {Device: "spare-b", Name: "SWITCH.example.com"},
		{Device: "edge", Name: "edge-1", Addresses: []identity.AddrKey{at("192.0.2.3"), at("192.0.2.9")}, Spaces: []identity.SpaceID{"lan"}, Ports: []Port{{Name: "1", Alias: "uplink"}, {Name: "2", Alias: "uplink"}}},
	})
	for _, c := range []struct {
		what string
		n    Neighbor
		want string
	}{
		{"its chassis", Neighbor{MAC: hw(1), Name: "access-1"}, "core"},
		{"the port's own address", Neighbor{remotePortMAC: hw(2)}, "access"},
		{"the port's own address, as it's stored", Neighbor{RemotePort: hw(2).String()}, "access"},
		{"a name, and the address of a port that two devices have", Neighbor{Name: "core-1", RemotePort: hw(9).String()}, "core"},
		{"an address", Neighbor{MAC: hw(77), Addresses: []netip.Addr{ip("203.0.113.9"), ip("192.0.2.2")}}, "access"},
		{"a name with another domain", Neighbor{Name: "CORE-1", RemotePort: "1/1"}, "core"},
		{"a chassis that two devices have, and a name", Neighbor{MAC: hw(9), Name: "access-1"}, "access"},
		{"a name that two devices have", Neighbor{Name: "switch"}, ""},
		{"nobody", Neighbor{MAC: hw(77), Name: "phone-20"}, ""},
		{"a name, and an address of another device", Neighbor{MAC: hw(77), Name: "core-1", Addresses: []netip.Addr{ip("192.0.2.77")}, RemotePort: "1/1"}, ""},
		{"a name, and an address that two devices have", Neighbor{Name: "core-1", Addresses: []netip.Addr{ip("192.0.2.9")}, RemotePort: "1/1"}, "core"},
		{"a name, and a port that's there", Neighbor{MAC: hw(77), Name: "core-1", RemotePort: "1/2"}, "core"},
		{"a name, and what's written on a port", Neighbor{MAC: hw(77), Name: "core-1", RemotePort: "77", RemotePortDescription: "to access"}, "core"},
		{"a name, and what's written on two ports", Neighbor{MAC: hw(77), Name: "edge-1", RemotePort: "77", RemotePortDescription: "uplink"}, "edge"},
		{"a name, and a port that isn't there", Neighbor{MAC: hw(77), Name: "core-1", RemotePort: "3/7"}, ""},
		{"a name, and the port of a laptop", Neighbor{MAC: hw(77), Name: "core-1", RemotePort: "00:00:5e:00:53:77", remotePortMAC: hw(77)}, ""},
		{"a name, and no port at all", Neighbor{Name: "CORE-1"}, ""},
		{"a name, and ports that aren't known yet", Neighbor{Name: "access-1", RemotePort: "3/7"}, "access"},
		{"nothing at all", Neighbor{}, ""},
	} {
		if got := r.Resolve("edge", c.n); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
	for _, c := range []struct {
		what string
		n    Neighbor
		want string
	}{
		{"by name", Neighbor{RemotePort: "1/2"}, "1/2"},
		{"by description", Neighbor{RemotePort: "ethernet 1/1"}, "1/1"},
		{"by number", Neighbor{RemotePort: "1002"}, "1/2"},
		{"by address", Neighbor{remotePortMAC: hw(1), RemotePort: "00:00:5e:00:53:01"}, "1/1"},
		{"by address, as it's stored", Neighbor{RemotePort: "00:00:5e:00:53:01"}, "1/1"},
		{"by what's written on it", Neighbor{RemotePort: "7", RemotePortDescription: "to access"}, "1/2"},
		{"not at all", Neighbor{RemotePort: "3/7"}, ""},
	} {
		if got := r.RemotePort("core", c.n); got != c.want {
			t.Errorf("the port %s: %q, want %q", c.what, got, c.want)
		}
	}
	if got := r.RemotePort("nobody", Neighbor{RemotePort: "1/1"}); got != "" {
		t.Errorf("a port of a device that isn't there: %q", got)
	}
}

// ---------------------------------------------------------------- roles

func TestAssign(t *testing.T) {
	t.Parallel()
	ports := []Port{{Name: "p1"}, {Name: "p2", LAG: "lag"}, {Name: "p3", LAG: "lag"}, {Name: "lag"}, {Name: "p4"}}
	now := at(60)
	for _, c := range []struct {
		what string
		s    Switch
		want string
	}{
		{"nothing known", Switch{}, "p1=unknown/waiting p2=unknown/waiting p3=unknown/waiting lag=unknown/waiting p4=unknown/waiting"},
		{"no neighbors", Switch{LinksRead: now}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"a switch behind one member of a LAG", Switch{LinksRead: now, Links: []Link{{"p2", "switch", now}}},
			"p1=edge p2=uplink/neighbor:switch p3=uplink/neighbor:switch lag=uplink/neighbor:switch p4=edge"},
		{"a phone", Switch{LinksRead: now, Links: []Link{{"p1", "", now}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"a polled access point without a table", Switch{LinksRead: now, Links: []Link{{"p1", "ap", now}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"a polled device whose table hasn't been read", Switch{LinksRead: now, Links: []Link{{"p1", "new", now}}},
			"p1=unknown/waiting:new p2=edge p3=edge lag=edge p4=edge"},
		{"itself", Switch{LinksRead: now, Links: []Link{{"p1", "me", now}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"another switch's address", Switch{LinksRead: now, Carries: map[string][]string{"switch": {"p4"}, "ap": {"p1"}}},
			"p1=edge p2=edge p3=edge lag=edge p4=uplink/address:switch"},
		{"a neighbor that just went quiet", Switch{LinksRead: now, Links: []Link{{"p1", "switch", at(30)}}},
			"p1=uplink/neighbor:switch p2=edge p3=edge lag=edge p4=edge"},
		{"a neighbor that's long gone", Switch{LinksRead: now, Links: []Link{{"p1", "switch", at(-1)}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"a neighbor that was replaced by a phone", Switch{LinksRead: now, Links: []Link{{"p1", "switch", at(45)}, {"p1", "", now}}},
			"p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"overrides", Switch{LinksRead: now, Links: []Link{{"p1", "switch", now}}, Overrides: map[string]Role{"p1": Edge, "p3": Uplink, "gone": Edge}},
			"p1=edge/override p2=uplink/override p3=uplink/override lag=uplink/override p4=edge"},
	} {
		c.s.Device, c.s.Ports = "me", ports
		all := []Switch{c.s, {Device: "switch", Forwards: ForwardsHosts}, {Device: "ap", Forwards: ForwardsNothing}, {Device: "new"}}
		var got []string
		for _, p := range ports {
			a := Assign(all)["me"][p.Name]
			s := p.Name + "=" + string(a.Role)
			if a.Reason != "" {
				s += "/" + string(a.Reason)
			}
			if a.Device != "" {
				s += ":" + a.Device
			}
			got = append(got, s)
		}
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s:\n  %s\nwant\n  %s", c.what, g, c.want)
		}
	}
}

func TestCarried(t *testing.T) {
	t.Parallel()
	run := func(mac int, port string, first, last int) Run {
		return Run{Entry: Entry{MAC: hw(mac), Port: port}, Span: Span{at(first), at(last)}, Current: last == 100, Polled: at(100)}
	}
	owner := func(m identity.MAC) string {
		return map[byte]string{1: "core", 2: "core", 3: "access", 4: "router", 5: "router", 6: "gone"}[m[5]]
	}
	got := Carried([]Run{
		run(1, "p1", 0, 50), run(2, "p2", 0, 60), // quiet for a while
		run(3, "p3", 0, 100), run(3, "p4", 0, 95), // it was moved
		run(4, "p5", 0, 100), run(5, "p6", 0, 100), // connected twice
		run(6, "p7", 0, 30), run(9, "p9", 0, 100),
	}, owner)
	same(t, "where the others are", got, map[string][]string{"access": {"p3"}, "core": {"p2"}, "router": {"p5", "p6"}})
}

// A switch can't join the LAGs that two others share by saying that it's one of them. One that doesn't
// say with whom it shares its own isn't asked.
func TestWhoSharesALAG(t *testing.T) {
	t.Parallel()
	lag := []Port{{Name: "lag", MLAG: 7}}
	for _, tt := range []struct {
		says []string
		want string
	}{{nil, "a"}, {[]string{"a"}, "a"}, {[]string{"c"}, "b"}} {
		w := Wire([]Switch{{Device: "a", Ports: lag, Peers: []string{"b"}}, {Device: "b", Ports: lag, Peers: tt.says}})
		if to := w.Place("b", "lag"); to.Device != tt.want {
			t.Errorf("if b shares LAGs with %v, its LAG is %v, want %s's", tt.says, to, tt.want)
		}
	}
}

// Two networks can have the same addresses. An address only names the device that has it in a network of
// the one who heard it.
func TestResolveInOtherNetworks(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("192.0.2.2")
	has := func(device, name string, space identity.SpaceID) Identity {
		return Identity{Device: device, Name: name, Addresses: []identity.AddrKey{{Space: space, IP: ip}}, Spaces: []identity.SpaceID{space}}
	}
	r := NewResolver([]Identity{
		has("north", "north-1", "n"), has("south", "south-1", "s"),
		{Device: "in n", Spaces: []identity.SpaceID{"n"}}, {Device: "in s", Spaces: []identity.SpaceID{"s"}},
		{Device: "in both", Spaces: []identity.SpaceID{"n", "s"}}, {Device: "in n and another", Spaces: []identity.SpaceID{"x", "n"}}, {Device: "in neither", Spaces: []identity.SpaceID{"x"}},
	})
	for by, want := range map[string][2]string{ // by its address alone, and if it's called north-1
		"in n": {"north", "north"}, "in s": {"south", "south"}, "in both": {"", "north"}, "in n and another": {"north", "north"}, "in neither": {"", ""}, "nobody": {"", ""},
	} {
		n := Neighbor{MAC: hw(77), Name: "switch", Addresses: []netip.Addr{ip}}
		got := [2]string{r.Resolve(by, n)}
		n.Name = "north-1"
		if got[1] = r.Resolve(by, n); got != want {
			t.Errorf("heard by one that's %s, it's %q, want %q", by, got, want)
		}
	}
}

// If several devices say that they have one name, it's the one's that an administrator calls that.
func TestWhoHasAName(t *testing.T) {
	t.Parallel()
	for given, want := range map[string]string{"core-1": "core", "the liar": ""} {
		r := NewResolver([]Identity{{Device: "liar", Name: "core-1", Given: "access-9"}, {Device: "core", Name: "CORE-1.example.com", Given: given}})
		if id := r.Resolve("", Neighbor{Name: "core-1"}); id != want {
			t.Errorf("a neighbor called core-1, where the device is called %q, is %q, want %q", given, id, want)
		}
	}
}

func TestWire(t *testing.T) {
	t.Parallel()
	now := at(60)
	lag := func(number uint32) []Port {
		return []Port{{Name: "p1", LAG: "lag"}, {Name: "p2", LAG: "lag"}, {Name: "lag", MLAG: number}, {Name: "p3"}}
	}
	all := []Switch{
		{Device: "a1", Ports: lag(7), LinksRead: now, Peers: []string{"a2"}},
		{Device: "a2", Ports: lag(7), LinksRead: now},
		// Another pair, that uses the same number.
		{Device: "b1", Ports: lag(7), LinksRead: now, Peers: []string{"b2"}},
		{Device: "b2", Ports: lag(7), LinksRead: now, Peers: []string{"b1"}, Links: []Link{{"p2", "a1", now}}},
		// Peers that share nothing, and one that nobody has heard of.
		{Device: "c1", Ports: lag(8), LinksRead: now, Peers: []string{"c2", "c9"}},
		{Device: "c2", Ports: lag(9), LinksRead: now},
		{Device: "a1x", Ports: lag(7), LinksRead: now},
	}
	for i := range all {
		all[i].Forwards = ForwardsHosts
	}
	for range 2 {
		slices.Reverse(all)
		w := Wire(all)
		var got []string
		for _, device := range []string{"a1", "a2", "b1", "b2", "c1", "c2", "a1x"} {
			for _, port := range []string{"p1", "lag", "p3"} {
				to := w.Place(device, port)
				got = append(got, fmt.Sprintf("%s/%s=%s/%s:%s", device, port, to.Device, to.Port, w.Role(device, port)))
			}
		}
		want := "a1/p1=a1/lag:edge a1/lag=a1/lag:edge a1/p3=a1/p3:edge a2/p1=a1/lag:edge a2/lag=a1/lag:edge a2/p3=a2/p3:edge " +
			"b1/p1=b1/lag:uplink b1/lag=b1/lag:uplink b1/p3=b1/p3:edge b2/p1=b1/lag:uplink b2/lag=b1/lag:uplink b2/p3=b2/p3:edge " +
			"c1/p1=c1/lag:edge c1/lag=c1/lag:edge c1/p3=c1/p3:edge c2/p1=c2/lag:edge c2/lag=c2/lag:edge c2/p3=c2/p3:edge " +
			"a1x/p1=a1x/lag:edge a1x/lag=a1x/lag:edge a1x/p3=a1x/p3:edge"
		if g := strings.Join(got, " "); g != want {
			t.Errorf("got\n  %s\nwant\n  %s", g, want)
		}
		if a := w.Assigned("b1", "p2"); a != (Assignment{Uplink, ByNeighbor, "a1"}) {
			t.Errorf("a member of the shared uplink is %+v", a)
		}
		if r := w.Role("a1", "p99"); r != Unknown {
			t.Errorf("a port that's gone is %q", r)
		}
	}
}

// ---------------------------------------------------------------- forwarding

// A host whose MAC a switch lists as its own is still behind the port that it's on.
func TestNotEverythingIsItsOwn(t *testing.T) {
	t.Parallel()
	mine, theirs := hw(1), hw(2)
	p := ReadPorts(&envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{
		{IfIndex: 1, IfName: proto.String("p1"), Mac: mine[:]}, {IfIndex: 2, IfName: proto.String("p2"), Mac: theirs[:]},
	}})
	p.NotOwn = map[identity.MAC]bool{theirs: true}
	same(t, "what it lists", p.MACs(), []identity.MAC{mine, theirs})
	if own := p.own(); !own[mine] || own[theirs] {
		t.Errorf("its own are %v", own)
	}
}

func TestReadForwarding(t *testing.T) {
	t.Parallel()
	row := func(mac int, port uint32, status envelopev1.FdbStatus) *envelopev1.FdbRow {
		m := hw(mac)
		return &envelopev1.FdbRow{Mac: m[:], FdbId: proto.Uint32(30), BridgePort: &port, Status: &status}
	}
	const learned, self, mgmt = envelopev1.FdbStatus_FDB_STATUS_LEARNED, envelopev1.FdbStatus_FDB_STATUS_SELF, envelopev1.FdbStatus_FDB_STATUS_MGMT
	own := hw(0x99)
	device := &envelopev1.SnmpInterfacesRows{
		Interfaces:  []*envelopev1.InterfaceRow{eth(101, "p1"), eth(102, "p2"), {IfIndex: 1, IfName: proto.String("cpu"), Mac: own[:]}},
		BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 101}, {BridgePort: 2, IfIndex: 102}},
	}
	ports := ReadPorts(device)
	table := func() *envelopev1.SnmpFdbRows {
		return &envelopev1.SnmpFdbRows{
			Entries: []*envelopev1.FdbRow{
				row(2, 2, learned), row(1, 1, learned), row(1, 1, learned), row(3, 2, mgmt), row(4, 1, self), row(5, 0, learned), row(6, 44, learned), row(0x99, 1, learned), row(0x99, 2, self), row(0x99, 2, mgmt),
				{Mac: []byte{0, 0, 0x5e, 0, 1, 7}, BridgePort: proto.Uint32(1)}, {Mac: []byte{1, 0, 0x5e, 0, 0, 1}, BridgePort: proto.Uint32(1)},
			},
			BridgePorts: device.BridgePorts,
			Vlans:       []*envelopev1.FdbVlanRow{{FdbId: 30, VlanId: 130}},
		}
	}
	f, err := ReadForwarding(table(), at(1), ports, at(0), false)
	if err != nil {
		t.Fatal(err)
	}
	// Its own MAC is only there where it has learned it: something with that MAC is behind the port.
	same(t, "the hosts", f.Entries, []Entry{{hw(1), 130, "p1"}, {hw(2), 130, "p2"}, {hw(3), 130, "p2"}, {hw(0x99), 130, "p1"}})
	if f.Skipped != 1 || len(f.Static) != 1 || !f.Static[Entry{hw(3), 130, "p2"}] {
		t.Errorf("%d were skipped, and %v are static", f.Skipped, f.Static)
	}

	// Without a map of its own, the one that came with the interfaces does.
	bare := table()
	bare.BridgePorts = nil
	if f, err := ReadForwarding(bare, at(1), ports, at(0), false); err != nil || len(f.Entries) != 4 {
		t.Errorf("without a map: %v and %v", f.Entries, err)
	}
	// The table of a VLAN has numbers of its own, which only mean something with its own map.
	ofVLAN := table()
	ofVLAN.BridgePorts = []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 102}, {BridgePort: 2, IfIndex: 101}}
	if f, err := ReadForwarding(ofVLAN, at(1), ports, at(0), true); err != nil || !slices.Equal(f.Entries, []Entry{{hw(1), 130, "p2"}, {hw(2), 130, "p1"}, {hw(3), 130, "p1"}, {hw(0x99), 130, "p2"}}) {
		t.Errorf("the table of a VLAN: %v and %v", f.Entries, err)
	}
	if f, err := ReadForwarding(bare, at(1), ports, at(0), true); err != nil || len(f.Entries) != 0 || f.Skipped != 6 {
		t.Errorf("the table of a VLAN without a map: %+v and %v", f, err)
	}
	// After a restart, the numbers mean something else.
	moved := table()
	moved.BridgePorts = []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 102}, {BridgePort: 2, IfIndex: 101}}
	if _, err := ReadForwarding(moved, at(1), ports, at(0), false); !errors.Is(err, ErrRenumbered) {
		t.Errorf("a map that disagrees with the interfaces: %v", err)
	}
	extra := table()
	extra.BridgePorts = append(slices.Clone(extra.BridgePorts), &envelopev1.BridgePortRow{BridgePort: 44, IfIndex: 144})
	if _, err := ReadForwarding(extra, at(1), ports, at(0), false); !errors.Is(err, ErrRenumbered) {
		t.Errorf("an interface that's newer than the list of them: %v", err)
	}
	if f, err := ReadForwarding(extra, at(1), ports, at(2), false); err != nil || f.Skipped != 1 {
		t.Errorf("an interface that isn't in a newer list either: %v and %v", f, err)
	}
}

func TestReadForwardingVLANListGuard(t *testing.T) {
	t.Parallel()
	mkPorts := func(vlans ...uint32) *Ports {
		rows := &envelopev1.SnmpInterfacesRows{
			Interfaces:  []*envelopev1.InterfaceRow{{IfIndex: 101, IfName: proto.String("p1"), IfType: proto.Uint32(typeEthernet)}},
			BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 101}},
		}
		for _, id := range vlans {
			rows.Vlans = append(rows.Vlans, &envelopev1.VlanRow{VlanId: id})
		}
		return ReadPorts(rows)
	}
	macBytes := func(n int) []byte {
		m := hw(n)
		return m[:]
	}
	fdb := &envelopev1.SnmpFdbRows{
		Table:       envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE,
		BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 101}},
		Vlans:       []*envelopev1.FdbVlanRow{{FdbId: 3, VlanId: 30}},
		Entries: []*envelopev1.FdbRow{
			{Mac: macBytes(1), FdbId: proto.Uint32(4092), BridgePort: proto.Uint32(1)}, // unmapped, not in {1, 10}
			{Mac: macBytes(2), FdbId: proto.Uint32(10), BridgePort: proto.Uint32(1)},   // unmapped, present in {1, 10}
			{Mac: macBytes(3), FdbId: proto.Uint32(3), BridgePort: proto.Uint32(1)},    // explicitly mapped -> 30
		},
	}
	// When the switch's VLAN list is present ({1, 10}), unmapped 4092 becomes unknown (0), 10 stays 10, mapped 3 stays 30.
	withList, err := ReadForwarding(fdb, at(1), mkPorts(1, 10), at(0), false)
	if err != nil {
		t.Fatal(err)
	}
	wantWithList := []Entry{{hw(1), 0, "p1"}, {hw(2), 10, "p1"}, {hw(3), 30, "p1"}}
	if !slices.Equal(withList.Entries, wantWithList) {
		t.Errorf("with VLAN list:\n  %v\nwant\n  %v", withList.Entries, wantWithList)
	}
	// When the switch has no VLAN list, unmapped 4092 keeps existing behavior (guessed as 4092).
	noList, err := ReadForwarding(fdb, at(1), mkPorts(), at(0), false)
	if err != nil {
		t.Fatal(err)
	}
	wantNoList := []Entry{{hw(1), 4092, "p1"}, {hw(2), 10, "p1"}, {hw(3), 30, "p1"}}
	if !slices.Equal(noList.Entries, wantNoList) {
		t.Errorf("without VLAN list:\n  %v\nwant\n  %v", noList.Entries, wantNoList)
	}
	// When the VLAN list is partial/failed (VLANsComplete == false), a partial list ({10}) must NOT suppress unmapped FDB 20.
	partial := mkPorts(10)
	partial.VLANsComplete = false
	fdbPartial := &envelopev1.SnmpFdbRows{
		Table:       envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE,
		BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 101}},
		Entries: []*envelopev1.FdbRow{
			{Mac: macBytes(1), FdbId: proto.Uint32(20), BridgePort: proto.Uint32(1)},
		},
	}
	gotPartial, err := ReadForwarding(fdbPartial, at(1), partial, at(0), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Entry{{hw(1), 20, "p1"}}; !slices.Equal(gotPartial.Entries, want) {
		t.Errorf("with partial VLAN list:\n  %v\nwant\n  %v", gotPartial.Entries, want)
	}
	// An unmapped FDB ID guess that contradicts rows.Vlans (VLAN 10 is already mapped to FDB 1) must be dropped to 0,
	// even if VLAN 10 is in ports.VLANs or ports.VLANsComplete is false.
	fdbContradict := &envelopev1.SnmpFdbRows{
		Table:       envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE,
		BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 101}},
		Vlans:       []*envelopev1.FdbVlanRow{{FdbId: 1, VlanId: 10}},
		Entries: []*envelopev1.FdbRow{
			{Mac: macBytes(1), FdbId: proto.Uint32(10), BridgePort: proto.Uint32(1)}, // unmapped FDB 10 != FDB 1 for VLAN 10
			{Mac: macBytes(2), FdbId: proto.Uint32(1), BridgePort: proto.Uint32(1)},  // explicitly mapped -> VLAN 10
		},
	}
	for _, complete := range []bool{true, false} {
		p := mkPorts(10, 100)
		p.VLANsComplete = complete
		got, err := ReadForwarding(fdbContradict, at(1), p, at(0), false)
		if err != nil {
			t.Fatal(err)
		}
		if want := []Entry{{hw(1), 0, "p1"}, {hw(2), 10, "p1"}}; !slices.Equal(got.Entries, want) {
			t.Errorf("contradicting rows.Vlans (complete=%t):\n  %v\nwant\n  %v", complete, got.Entries, want)
		}
	}
}

func TestHistory(t *testing.T) {
	t.Parallel()
	a, b := Entry{MAC: hw(1), VLAN: 30, Port: "p1"}, Entry{MAC: hw(2), VLAN: 30, Port: "p1"}
	var h History
	add := func(minute int, want []Entry, entries ...Entry) {
		t.Helper()
		if got := h.Add(at(minute), entries); !slices.Equal(got, want) {
			t.Errorf("the poll at %d changed %v, want %v", minute, got, want)
		}
	}
	add(0, []Entry{a}, a, a)
	add(5, nil, a)
	add(10, []Entry{a, b}, b) // one left, one came
	add(15, nil, b)
	add(20, []Entry{a}, a, b)
	add(20, nil) // the same poll again, whatever it says now
	same(t, "what was there when", h.Spans[a], []Span{{at(0), at(5)}, {at(20), at(20)}})
	add(12, []Entry{a}, a, b) // a late one
	add(17, []Entry{a, b}, a)
	same(t, "with late polls", h.Spans[a], []Span{{at(0), at(5)}, {at(12), at(12)}, {at(17), at(20)}})
	same(t, "one that was split", h.Spans[b], []Span{{at(10), at(15)}, {at(20), at(20)}})
	runs := h.Runs("sw")
	if len(runs) != 5 || !runs[2].Current || runs[1].Current || !runs[4].Current || !runs[0].Polled.Equal(at(20)) {
		t.Errorf("the runs are %+v", runs)
	}
}

// ---------------------------------------------------------------- locations

// site is a View for tests. Ports are edges unless they're in roles.
type site struct {
	roles map[Place]Role
	hosts map[Place]int
	lags  map[Place]Place
}

func (s site) Place(device, port string) Place {
	if p, ok := s.lags[Place{device, port}]; ok {
		return p
	}
	return Place{device, port}
}

func (s site) Role(device, port string) Role {
	if r, ok := s.roles[Place{device, port}]; ok {
		return r
	}
	return Edge
}

func (s site) Hosts(p Place) int { return s.hosts[p] }

// seen is a run of the host on a port, from one minute to another. The table was last read at
// 100.
func seen(device, port string, vlan uint32, first, last int) Run {
	return Run{Entry: Entry{MAC: hw(1), VLAN: vlan, Port: port}, Device: device, Span: Span{at(first), at(last)}, Current: last == 100, Polled: at(100)}
}

// dark is a run on a switch that hasn't been read since.
func dark(r Run) Run {
	r.Polled, r.Current = r.Last, true
	return r
}

func TestLocate(t *testing.T) {
	t.Parallel()
	v := site{
		roles: map[Place]Role{{"a", "up"}: Uplink, {"b", "up"}: Uplink, {"c", "p1"}: Unknown},
		hosts: map[Place]int{{"a", "p1"}: 1, {"a", "p2"}: 1, {"b", "p1"}: 1, {"b", "wifi"}: 30, {"m1", "lag"}: 5, {"d", "core"}: 200},
		lags:  map[Place]Place{{"a", "p7"}: {"a", "lag"}, {"a", "p8"}: {"a", "lag"}, {"m2", "lag"}: {"m1", "lag"}},
	}
	for _, c := range []struct {
		what string
		runs []Run
		want string
	}{
		{"on one switch", []Run{seen("a", "p1", 30, 0, 100), seen("b", "up", 30, 0, 100)}, "30:a/p1@0-100"},
		{"only on uplinks", []Run{seen("a", "up", 30, 0, 100), seen("b", "up", 30, 0, 100)}, ""},
		{"in two VLANs", []Run{seen("a", "p1", 40, 0, 100), seen("a", "p1", 30, 5, 100)}, "30:a/p1@5-100 40:a/p1@0-100"},
		{"quiet in one of its VLANs", []Run{seen("a", "p1", 40, 0, 100), seen("a", "p1", 30, 0, 80)}, "30:a/p1@0-80 40:a/p1@0-100"},
		{"in another VLAN since", []Run{seen("a", "p1", 40, 85, 100), seen("a", "p1", 30, 0, 80)}, "40:a/p1@85-100"},
		{"on a port whose role isn't known", []Run{seen("c", "p1", 30, 0, 100)}, "waiting"},
		{"there, and known somewhere else", []Run{seen("c", "p1", 30, 0, 100), seen("a", "p1", 30, 0, 100)}, "waiting 30:a/p1@0-100"},

		{"moved on one switch", []Run{seen("a", "p1", 30, 0, 50), seen("a", "p2", 30, 55, 100)}, "30:a/p2@55-100"},
		{"moved to another", []Run{seen("a", "p1", 30, 0, 50), seen("a", "up", 30, 55, 100), seen("b", "p1", 30, 52, 100)}, "30:b/p1@52-100"},
		{"moved to a busy port", []Run{seen("a", "p1", 30, 0, 50), seen("a", "up", 30, 55, 100), seen("b", "wifi", 30, 52, 100)}, "30:b/wifi@52-100"},
		{"moved, and the old switch hasn't noticed", []Run{seen("a", "p1", 30, 0, 100), seen("b", "p1", 30, 98, 100)}, "30:b/p1@98-100"},
		{"moved to another VLAN and port", []Run{seen("a", "p1", 30, 0, 90), seen("b", "p1", 40, 92, 100)}, "40:b/p1@92-100"},

		{"moved to a busy port, out of sight of the old switch", []Run{seen("a", "p1", 30, 0, 50), seen("b", "wifi", 30, 52, 100)}, "30:b/wifi@52-100"},
		{"moved away from a switch that doesn't answer any more", []Run{dark(seen("a", "p1", 30, 0, 30)), seen("b", "wifi", 30, 20, 100)}, "30:b/wifi@20-100"},
		{"on a switch that doesn't answer any more", []Run{dark(seen("a", "p1", 30, 0, 30)), seen("b", "up", 30, 0, 100)}, "30:a/p1@0-30"},

		{"behind a switch that nobody polls", []Run{seen("b", "p1", 30, 0, 100), seen("d", "core", 30, 50, 100)}, "30:b/p1@0-100"},
		{"behind one, and quiet for a poll", []Run{seen("b", "p1", 30, 0, 90), seen("d", "core", 30, 50, 100)}, "30:b/p1@0-90"},
		{"behind one, and gone for long", []Run{seen("b", "p1", 30, 0, 30), seen("d", "core", 30, 50, 100)}, "30:d/core@50-100"},

		{"on a LAG, by its members", []Run{seen("a", "p7", 30, 0, 50), seen("a", "p8", 30, 55, 100)}, "30:a/lag@0-100"},
		{"on a LAG that two switches share", []Run{seen("m1", "lag", 30, 20, 100), seen("m2", "lag", 30, 0, 95)}, "30:m1/lag@0-100"},

		{"in an unknown VLAN", []Run{seen("a", "p1", 0, 0, 100)}, "0:a/p1@0-100"},
		{"in an unknown VLAN too", []Run{seen("a", "p1", 0, 50, 100), seen("a", "p1", 30, 0, 95)}, "30:a/p1@0-95"},
		{"in an unknown VLAN by now", []Run{seen("b", "p1", 0, 70, 100), seen("a", "p1", 30, 0, 30)}, "0:b/p1@70-100"},
		{"moved to a switch that doesn't tell VLANs", []Run{seen("a", "p1", 30, 0, 50), seen("b", "p1", 0, 52, 100)}, "0:b/p1@52-100"},
		{"moved to such a switch, and the old one doesn't answer", []Run{dark(seen("a", "p1", 30, 0, 50)), seen("b", "p1", 0, 52, 100)}, "30:a/p1@0-50"},
		{"behind such a switch, on one that tells", []Run{seen("b", "p1", 30, 0, 100), seen("d", "core", 0, 50, 100)}, "30:b/p1@0-100"},
		{"behind such a switch, and quiet for a poll", []Run{seen("b", "p1", 30, 0, 90), seen("d", "core", 0, 50, 100)}, "30:b/p1@0-90"},
		{"at the same port, and it doesn't tell the VLAN any more", []Run{seen("a", "p1", 30, 0, 50), seen("a", "p1", 0, 52, 100)}, "30:a/p1@0-50"},

		{"quiet for long", []Run{seen("a", "p1", 30, 0, 10), seen("b", "p1", 30, 12, 20)}, "30:b/p1@12-20"},
		{"quiet now and then", []Run{seen("a", "p1", 30, 0, 10), seen("a", "p1", 30, 60, 70), seen("a", "p1", 30, 95, 100)}, "30:a/p1@0-100"},
		{"back after a while", []Run{seen("a", "p1", 30, 0, 10), seen("a", "p1", 30, 95, 100)}, "30:a/p1@95-100"},
		{"away and back", []Run{seen("a", "p1", 30, 0, 40), seen("a", "p2", 30, 45, 50), seen("a", "p1", 30, 55, 100)}, "30:a/p1@55-100"},
		{"in another VLAN elsewhere, and back", []Run{seen("a", "p1", 30, 0, 40), seen("b", "p1", 40, 45, 50), seen("a", "p1", 30, 55, 100)}, "30:a/p1@55-100"},
		{"on a trunk, and quiet by turns", []Run{seen("a", "p1", 30, 0, 40), seen("a", "p1", 40, 45, 50), seen("a", "p1", 30, 55, 100)}, "30:a/p1@0-100 40:a/p1@45-50"},
		{"nowhere", nil, ""},
	} {
		for range 3 {
			slices.Reverse(c.runs)
			if got := describe(Locate(c.runs, v)); got != c.want {
				t.Errorf("%s: %q, want %q", c.what, got, c.want)
			}
		}
	}
}

func describe(list []Location, waiting bool) string {
	var out []string
	if waiting {
		out = append(out, "waiting")
	}
	for _, l := range list {
		out = append(out, fmt.Sprintf("%d:%s/%s@%.0f-%.0f", l.VLAN, l.Device, l.Port, l.Since.Sub(start).Minutes(), l.Last.Sub(start).Minutes()))
	}
	return strings.Join(out, " ")
}

func TestChanges(t *testing.T) {
	t.Parallel()
	loc := func(vlan uint32, device, port string, since, last int) Location {
		return Location{VLAN: vlan, Place: Place{device, port}, Since: at(since), Last: at(last)}
	}
	for _, c := range []struct {
		what     string
		was, now []Location
		want     string
	}{
		{"nothing before", nil, []Location{loc(30, "a", "p1", 0, 5)}, ""},
		{"nothing new", []Location{loc(30, "a", "p1", 0, 5)}, []Location{loc(30, "a", "p1", 0, 10)}, ""},
		{"another port", []Location{loc(30, "a", "p1", 0, 5)}, []Location{loc(30, "a", "p2", 10, 10)}, "moved a/p1→a/p2"},
		{"another port, seen before the old one forgot", []Location{loc(30, "a", "p1", 0, 5)}, []Location{loc(30, "b", "p1", 4, 10)}, "moved a/p1→b/p1"},
		{"a phone, in both of its VLANs", []Location{loc(30, "a", "p1", 0, 5), loc(40, "a", "p1", 0, 5)},
			[]Location{loc(30, "a", "p2", 10, 10), loc(40, "a", "p2", 10, 10)}, "moved a/p1→a/p2"},
		{"another VLAN", []Location{loc(30, "a", "p1", 0, 5)}, []Location{loc(40, "a", "p1", 10, 10)}, "vlan 30→40"},
		{"another port and VLAN", []Location{loc(30, "a", "p1", 0, 5)}, []Location{loc(40, "a", "p2", 10, 10)}, "moved a/p1→a/p2 vlan 30→40"},
		{"another port, and one VLAN instead of two", []Location{loc(30, "a", "p1", 0, 5), loc(40, "a", "p1", 0, 5)}, []Location{loc(50, "a", "p2", 10, 10)},
			"moved a/p1→a/p2 vlan 30→50 vlan 40→50"},
		{"another port, and two other VLANs", []Location{loc(30, "a", "p1", 0, 5)}, []Location{loc(40, "a", "p2", 10, 10), loc(50, "a", "p2", 10, 10)}, "moved a/p1→a/p2 vlan 30→40"},
		{"from two ports to one, and another VLAN", []Location{loc(30, "a", "p1", 0, 5), loc(40, "b", "p1", 0, 5)}, []Location{loc(50, "a", "p2", 10, 10)},
			"moved a/p1→a/p2 vlan 30→50 moved b/p1→a/p2 vlan 40→50"},
		{"another VLAN, that it was already seen in", []Location{loc(30, "a", "p1", 0, 5), loc(40, "a", "p1", 6, 6)}, []Location{loc(40, "a", "p1", 6, 10)}, "vlan 30→40"},
		{"one VLAN less", []Location{loc(30, "a", "p1", 0, 5), loc(40, "a", "p1", 0, 5)}, []Location{loc(40, "a", "p1", 0, 10)}, ""},
		{"one VLAN more", []Location{loc(30, "a", "p1", 0, 5)}, []Location{loc(30, "a", "p1", 0, 10), loc(40, "a", "p1", 10, 10)}, ""},
		{"one place less", []Location{loc(30, "a", "p1", 0, 5), loc(40, "b", "p1", 0, 5)}, []Location{loc(40, "b", "p1", 0, 10)}, ""},
		{"a VLAN that's known now", []Location{loc(0, "a", "p1", 0, 5)}, []Location{loc(30, "a", "p1", 10, 10)}, ""},
		{"an uplink that was mistaken for an edge", []Location{loc(30, "a", "p1", 10, 15)}, []Location{loc(30, "b", "p1", 0, 15)}, ""},
		{"nowhere any more", []Location{loc(30, "a", "p1", 10, 15)}, nil, ""},
	} {
		var got []string
		for _, x := range Changes(c.was, c.now) {
			if x.Moved {
				got = append(got, fmt.Sprintf("moved %s/%s→%s/%s", x.From.Device, x.From.Port, x.To.Device, x.To.Port))
			}
			if x.VLANChanged {
				got = append(got, fmt.Sprintf("vlan %d→%d", x.From.VLAN, x.To.VLAN))
			}
		}
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s: %q, want %q", c.what, g, c.want)
		}
	}
}

// Older switches have a type of their own for each speed. A cable goes in there all the same.
func TestPhysical(t *testing.T) {
	t.Parallel()
	for kind, want := range map[uint32]bool{6: true, 62: true, 69: true, 117: true, 1: false, 24: false, 53: false, 71: false, 136: false, 161: false} {
		p := ReadPorts(&envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{{IfIndex: 1, IfType: &kind, Duplex: envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_HALF.Enum()}}}).List[0]
		if p.Physical() != want || p.Duplex != envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_HALF {
			t.Errorf("an interface of type %d is a port: %v, want %v; its duplex mode is %v", kind, p.Physical(), want, p.Duplex)
		}
	}
}

// What access points and gateways say about their interfaces: all of them are Ethernet. A cable only goes into some.
func TestSockets(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct{ sockets, others string }{
		"an access point":           {"eth0 eth1", "ra0 rai7 apcli0 apclii0 eth0.100 br0 br0.102 ra0.1"},
		"another maker's":           {"eth0", "wifi0 ath0 ath10 wifi0ap3 wl0 wl0.1 phy0-ap0"},
		"a gateway":                 {"eth0 eth1 eth4", "dummy0 switch0 switch0.1 gretap0 erspan0 ifb0 br100 bond0"},
		"a switch":                  {"0/1 0/24 Gi1/0/1 ge-0/0/1 port1.0.1 port1.0.2 swp1 1.1 1.2 X1 A1 lan1 bridge-port", ""},
		"a VLAN on a numbered port": {"1/1 1/2", "1/1.30"},
	} {
		rows, i := &envelopev1.SnmpInterfacesRows{}, uint32(0)
		add := func(names string) {
			for name := range strings.FieldsSeq(names) {
				i++
				rows.Interfaces = append(rows.Interfaces, &envelopev1.InterfaceRow{IfIndex: i, IfName: &name, IfType: proto.Uint32(6)})
			}
		}
		add(tt.sockets)
		add(tt.others)
		var sockets []string
		for _, p := range ReadPorts(rows).List {
			if p.Physical() {
				sockets = append(sockets, p.Name)
			}
		}
		if got := strings.Join(sockets, " "); got != tt.sockets {
			t.Errorf("%s: got the sockets %s, want %s", what, got, tt.sockets)
		}
	}
}
