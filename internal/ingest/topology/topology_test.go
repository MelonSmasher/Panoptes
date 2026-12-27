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
		{"a switch behind one member of a LAG", Switch{LinksRead: now, Links: []Link{{Port: "p2", Device: "switch", Last: now}}},
			"p1=edge p2=uplink/neighbor:switch p3=uplink/neighbor:switch lag=uplink/neighbor:switch p4=edge"},
		{"a phone", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "", Last: now}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"a polled access point without a table", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "ap", Last: now}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"a polled device whose table hasn't been read", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "new", Last: now}}},
			"p1=unknown/waiting:new p2=edge p3=edge lag=edge p4=edge"},
		{"itself", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "me", Last: now}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"another switch's address", Switch{LinksRead: now, Carries: map[string][]string{"switch": {"p4"}, "ap": {"p1"}}},
			"p1=edge p2=edge p3=edge lag=edge p4=uplink/address:switch"},
		{"a neighbor that just went quiet", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "switch", Last: at(30)}}},
			"p1=uplink/neighbor:switch p2=edge p3=edge lag=edge p4=edge"},
		{"a neighbor that's long gone", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "switch", Last: at(-1)}}}, "p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"a neighbor that was replaced by a phone", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "switch", Last: at(45)}, {Port: "p1", Device: "", Last: now}}},
			"p1=edge p2=edge p3=edge lag=edge p4=edge"},
		{"overrides", Switch{LinksRead: now, Links: []Link{{Port: "p1", Device: "switch", Last: now}}, Overrides: map[string]Role{"p1": Edge, "p3": Uplink, "gone": Edge}},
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

// A core can't be asked for its neighbors, or doesn't speak their protocol. By the addresses in its table, its ports lead to whichever switch
// comes first of those behind them. What the one at the other end says counts for more, as long as nothing speaks against it.
func TestWhatOnlyTheOtherEndSays(t *testing.T) {
	t.Parallel()
	now := at(60)
	ports := []Port{{Name: "p1"}, {Name: "p2", LAG: "lag"}, {Name: "p3", LAG: "lag"}, {Name: "lag"}}
	// says is a switch that hears the core on its port up, if it does, and maybe others there.
	says := func(device, port string, last time.Time, others ...string) Switch {
		s := Switch{Device: device, Ports: []Port{{Name: "up"}}, LinksRead: now, Forwards: ForwardsHosts, Links: []Link{{Port: "up", Device: "core", At: port, Last: last}}}
		for _, o := range others {
			s.Links = append(s.Links, Link{Port: "up", Device: o, Last: now})
		}
		return s
	}
	behind := map[string][]string{"access": {"p1", "p2"}, "dist": {"p1"}, "dist-2": {"p2"}}
	for _, c := range []struct {
		what   string
		core   Switch
		others []Switch
		want   string
	}{
		{"nobody", Switch{}, nil, "p1=address:access lag=address:access"},
		{"the other end", Switch{}, []Switch{says("dist", "p1", now)}, "p1=neighbor:dist said lag=address:access"},
		{"the other end of a part of a LAG", Switch{}, []Switch{says("dist", "p3", now)}, "p1=address:access lag=neighbor:dist said"},
		{"the other ends of both parts of a LAG", Switch{}, []Switch{says("dist-2", "p2", now), says("dist", "p3", now)}, "p1=address:access lag=neighbor:dist said"},
		{"a port that nobody has", Switch{}, []Switch{says("dist", "p9", now)}, "p1=address:access lag=address:access"},
		{"the other end, without its port", Switch{}, []Switch{says("dist", "", now)}, "p1=address:access lag=address:access"},
		{"both ends", Switch{Links: []Link{{Port: "p1", Device: "dist", Last: now}}}, []Switch{says("dist", "p1", now)}, "p1=neighbor:dist lag=address:access"},
		{"the core hears another one there", Switch{Links: []Link{{Port: "p1", Device: "dist-2", Last: now}}}, []Switch{says("dist", "p1", now)}, "p1=neighbor:dist-2 lag=address:access"},
		{"the core hears another one on another part of the LAG", Switch{Links: []Link{{Port: "p2", Device: "dist-2", Last: now}}}, []Switch{says("dist", "p3", now)}, "p1=address:access lag=neighbor:dist-2"},
		{"the core hears somebody there that nobody reads", Switch{Links: []Link{{Port: "p1", Last: now}}}, []Switch{says("dist", "p1", now)}, "p1=address:access lag=address:access"},
		{"the core has just stopped hearing another one", Switch{Links: []Link{{Port: "p1", Device: "dist-2", Last: at(30)}}}, []Switch{says("dist", "p1", now)}, "p1=neighbor:dist said lag=address:access"},
		{"so has the other end", Switch{Links: []Link{{Port: "p1", Device: "dist-2", Last: at(30)}}}, []Switch{says("dist", "p1", at(30))}, "p1=neighbor:dist-2 lag=address:access"},
		{"the other end hasn't heard it the last time", Switch{}, []Switch{says("dist", "p1", at(30))}, "p1=neighbor:dist said lag=address:access"},
		{"the other end hasn't heard it for long", Switch{}, []Switch{says("dist", "p1", at(-1))}, "p1=address:access lag=address:access"},
		{"two that say so", Switch{}, []Switch{says("dist", "p1", now), says("dist-2", "p1", now)}, "p1=address:access lag=address:access"},
		{"two, and only one hears the other", Switch{}, []Switch{says("dist", "p1", now, "dist-2"), says("dist-2", "p1", now)}, "p1=address:access lag=address:access"},
		{"two on something in between", Switch{}, []Switch{says("dist", "p1", now, "dist-2"), says("dist-2", "p1", now, "dist")}, "p1=neighbor:dist said lag=address:access"},
		{"two, one after the other", Switch{}, []Switch{says("dist", "p1", at(30)), says("dist-2", "p1", now)}, "p1=neighbor:dist-2 said lag=address:access"},
		{"a person", Switch{Overrides: map[string]Role{"p1": Edge}}, []Switch{says("dist", "p1", now)}, "p1=override: lag=address:access"},
		{"one that forwards nothing", Switch{}, []Switch{{Device: "router", Ports: []Port{{Name: "up"}}, LinksRead: now, Forwards: ForwardsNothing, Links: []Link{{Port: "up", Device: "core", At: "p1", Last: now}}}}, "p1=address:access lag=address:access"},
	} {
		c.core.Device, c.core.Ports, c.core.LinksRead, c.core.Carries, c.core.Forwards = "core", ports, now, behind, ForwardsHosts
		all := append([]Switch{c.core}, c.others...)
		for _, name := range []string{"access", "dist", "dist-2"} { // those that are only read
			if !slices.ContainsFunc(all, func(s Switch) bool { return s.Device == name }) {
				all = append(all, Switch{Device: name, Forwards: ForwardsHosts})
			}
		}
		got := map[bool]string{}
		for _, backwards := range []bool{false, true} {
			if backwards {
				slices.Reverse(all)
			}
			is := Assign(all)["core"]
			var out []string
			for _, port := range []string{"p1", "lag"} {
				a := is[port]
				s := port + "=" + string(a.Reason) + ":" + a.Device
				if a.Said {
					s += " said"
				}
				out = append(out, s)
			}
			if is["p2"] != is["lag"] || is["p3"] != is["lag"] {
				t.Errorf("%s: the parts of the LAG are %+v and %+v, and it's %+v", c.what, is["p2"], is["p3"], is["lag"])
			}
			got[backwards] = strings.Join(out, " ")
		}
		if got[false] != c.want || got[true] != c.want {
			t.Errorf("%s:\n  %s\n  %s\nwant\n  %s", c.what, got[false], got[true], c.want)
		}
	}
}

// The table for the whole switch and the table for one VLAN can have the same
// sighting and be read again at different times.
func TestCarriedSameSpanInTwoTables(t *testing.T) {
	t.Parallel()
	owner := func(identity.MAC) string { return "access" }
	a := Run{Entry: Entry{MAC: hw(1), VLAN: 10, Port: "p1"}, Span: Span{at(0), at(0)}, Polled: at(30)}
	b := a
	check := func(what string, want ...string) {
		t.Helper()
		for _, runs := range [][]Run{{a, b}, {b, a}} {
			if got := Carried(runs, owner)["access"]; !slices.Equal(got, want) {
				t.Errorf("%s, first table read at %v, got %v, want %v", what, runs[0].Polled, got, want)
			}
		}
	}
	b.Polled = at(60)
	check("quiet for exactly one hour", "p1")
	b.Polled = at(61)
	check("quiet for over an hour")
	b.Port = "p2"
	check("the port name decides between different ports", "p1")
	b.Port, b.Polled, b.Current = "p1", b.Last, true
	a.Polled = at(90)
	check("still in one table", "p1")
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

// A router lists a MAC address that belongs to another device in the inventory: to itself, by an address that it doesn't list. Whoever
// announces that one under the router's name is the router. The name alone, or the address alone, is nobody's.
func TestResolveByAListedMACAndTheName(t *testing.T) {
	t.Parallel()
	port := []Port{{Name: "1:23", IfIndex: 1023, Type: typeEthernet, MAC: hw(1)}}
	r := NewResolver([]Identity{
		{Device: "core", Name: "core-1.example.com", Given: "Core", Listed: []identity.MAC{hw(1), hw(1), hw(5), hw(6)}, Ports: port},
		{Device: "access", Name: "access-1", Given: "access-1", MACs: []identity.MAC{hw(2), hw(6)}, Ports: port},
		{Device: "other", Name: "other-1", Given: "other-1", Listed: []identity.MAC{hw(5)}, Ports: port},
	})
	elsewhere := []netip.Addr{netip.MustParseAddr("198.51.100.1")} // none that anybody lists
	for what, c := range map[string]struct {
		n    Neighbor
		want string
	}{
		"its chassis, and what it calls itself":           {Neighbor{MAC: hw(1), Name: "CORE-1", Addresses: elsewhere, RemotePort: "23"}, "core"},
		"its chassis, and what people call it":            {Neighbor{MAC: hw(1), Name: "core.example.org", Addresses: elsewhere}, "core"},
		"the address of its port, and its name":           {Neighbor{MAC: hw(77), RemotePort: hw(1).String(), Name: "core-1", Addresses: elsewhere}, "core"},
		"its chassis alone":                               {Neighbor{MAC: hw(1), Addresses: elsewhere, RemotePort: "23"}, ""},
		"a host that has the address":                     {Neighbor{MAC: hw(1), Name: "server-7", RemotePort: hw(1).String()}, ""},
		"its name alone":                                  {Neighbor{MAC: hw(77), Name: "core-1", RemotePort: "23"}, ""},
		"its name, and an address elsewhere":              {Neighbor{MAC: hw(77), Name: "core-1", Addresses: elsewhere, RemotePort: "1:23"}, ""},
		"an address that two list, and the name of one":   {Neighbor{MAC: hw(5), Name: "core-1", Addresses: elsewhere}, ""},
		"another's own address, although this one has it": {Neighbor{MAC: hw(6), Name: "core-1", Addresses: elsewhere}, "access"},
	} {
		if got := r.Resolve("access", c.n); got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}

// Many switches announce their ports by number alone.
func TestPortsByNumber(t *testing.T) {
	t.Parallel()
	eth := func(name string, index uint32) Port { return Port{Name: name, IfIndex: index, Type: typeEthernet} }
	made := Port{Name: "1:23", IfIndex: 5023, Type: typeVirtual}
	for what, c := range map[string]struct {
		ports []Port
		says  Neighbor
		want  string
	}{
		"with a colon":                             {[]Port{eth("1:2", 1002), eth("1:23", 1023), eth("1:123", 1123)}, Neighbor{RemotePort: "23"}, "1:23"},
		"with a slash":                             {[]Port{eth("1/3", 3), eth("1/23", 1023)}, Neighbor{RemotePort: "23"}, "1/23"},
		"with a word before it":                    {[]Port{eth("Gi1/0/3", 10103), eth("Gi1/0/23", 10123)}, Neighbor{RemotePort: "23"}, "Gi1/0/23"},
		"over CDP":                                 {[]Port{eth("1:23", 1023)}, Neighbor{Protocol: CDP, RemotePort: "23"}, "1:23"},
		"another port has that number in tables":   {[]Port{eth("1:5", 23), eth("1:23", 1023)}, Neighbor{RemotePort: "23"}, "1:23"},
		"the exact name comes first":               {[]Port{eth("1:23", 1023), eth("23", 9)}, Neighbor{RemotePort: "23"}, "23"},
		"and so does the description":              {[]Port{eth("1:23", 1023), {Name: "x", Description: "23", Type: typeEthernet}}, Neighbor{RemotePort: "23"}, "x"},
		"in a stack, it can be either":             {[]Port{eth("1:23", 1023), eth("2:23", 2023), eth("1:5", 23)}, Neighbor{RemotePort: "23"}, ""},
		"in a stack, by what's written on it":      {[]Port{eth("1:23", 1023), {Name: "2:23", Alias: "to access", Type: typeEthernet}}, Neighbor{RemotePort: "23", RemotePortDescription: "to access"}, "2:23"},
		"only one of them takes a cable":           {[]Port{made, eth("2:23", 2023)}, Neighbor{RemotePort: "23"}, "2:23"},
		"none that takes a cable":                  {[]Port{made, eth("1:5", 23)}, Neighbor{RemotePort: "23"}, "1:5"},
		"by its number in tables, as before":       {[]Port{eth("1:23", 1001), eth("1:1", 1023)}, Neighbor{RemotePort: "1001"}, "1:23"},
		"a VLAN on a port isn't one":               {[]Port{eth("ge-0/0/1.23", 600)}, Neighbor{RemotePort: "23"}, ""},
		"a part of a number isn't one":             {[]Port{eth("1:123", 1123)}, Neighbor{RemotePort: "23"}, ""},
		"what isn't a number only fits as a whole": {[]Port{eth("1/a", 1)}, Neighbor{RemotePort: "a"}, ""},
	} {
		r := NewResolver([]Identity{{Device: "far", Ports: c.ports}})
		if got := r.RemotePort("far", c.says); got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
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
		{Device: "b2", Ports: lag(7), LinksRead: now, Peers: []string{"b1"}, Links: []Link{{Port: "p2", Device: "a1", Last: now}}},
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
		if a := w.Assigned("b1", "p2"); a != (Assignment{Role: Uplink, Reason: ByNeighbor, Device: "a1"}) {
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
	leads map[Place]string
	since map[Place]time.Time // of the uplinks
	// partners share the LAGs on these ports, and unread are switches that haven't been asked for long.
	partners map[Place]string
	unread   map[string]bool
	hosts    map[Place]int
	lags     map[Place]Place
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

func (s site) LeadsTo(device, port string) string { return s.leads[Place{device, port}] }

func (s site) Partner(device, port string) (string, bool) {
	other := s.partners[Place{device, port}]
	return other, other != "" && !s.unread[other]
}

func (s site) LeadsSince(p Place) time.Time { return s.since[p] }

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

// A switch at the other end counts whether it's polled or not, until it's been gone for a while. Hosts that an administrator
// says are plugged in there are.
func TestPortsThatLeadOn(t *testing.T) {
	t.Parallel()
	read := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration, port string, isSwitch bool) Link {
		return Link{Port: port, Last: read.Add(-ago), Switch: isSwitch}
	}
	w := Wire([]Switch{{
		Device: "core", LinksRead: read, Overrides: map[string]Role{"typed": Edge, "crowd, typed": Edge},
		Ports: []Port{{Name: "now"}, {Name: "phone"}, {Name: "lately"}, {Name: "long ago"}, {Name: "typed"}, {Name: "member", LAG: "lag"}, {Name: "lag"}, {Name: "replaced"}, {Name: "nobody"},
			{Name: "crowd"}, {Name: "crowded phone"}, {Name: "crowded access point"}, {Name: "crowd, typed"}, {Name: "crowd that says nothing"},
			{Name: "two phones"}, {Name: "lldp and cdp phone"}, {Name: "phone and computer"}, {Name: "two access points"}, {Name: "phone and access point"}, {Name: "power cut"}},
		Crowded: map[string]bool{"crowd": true, "crowded phone": true, "crowded access point": true, "crowd, typed": true, "crowd that says nothing": true,
			"two phones": true, "lldp and cdp phone": true, "two access points": true, "phone and access point": true},
		Carries: map[string][]string{"ap": {"crowded access point", "two access points", "phone and access point"}, "ap2": {"two access points"}},
		Links: []Link{at(0, "now", true), at(0, "phone", false), at(time.Minute, "lately", true), at(2*Linger, "long ago", true), at(0, "typed", true), at(0, "member", true),
			at(time.Minute, "replaced", true), at(0, "replaced", false), {Port: "crowded phone", Last: read, Access: true}, at(0, "crowd that says nothing", false),
			{Port: "two phones", Who: "p1", Last: read, Access: true}, {Port: "two phones", Who: "p2", Last: read, Access: true},
			{Port: "lldp and cdp phone", Who: "p3", Last: read, Access: true}, {Port: "lldp and cdp phone", Who: "p3", Last: read, Switch: true},
			{Port: "phone and computer", Who: "p4", Last: read, Access: true}, {Port: "phone and computer", Who: "pc1", Last: read},
			{Port: "phone and access point", Who: "p5", Last: read, Access: true}},
	}, {Device: "ap", Forwards: ForwardsNothing, AccessPoint: true}, {Device: "ap2", Forwards: ForwardsNothing, AccessPoint: true}})
	for port, want := range map[string]bool{"now": true, "phone": false, "lately": true, "long ago": false, "typed": false, "member": true, "lag": true, "replaced": false, "nobody": false,
		"crowd": true, "crowded phone": false, "crowded access point": false, "crowd, typed": false, "crowd that says nothing": true,
		"two phones": true, "lldp and cdp phone": false, "phone and computer": false, "two access points": true, "phone and access point": true} {
		if got := w.LeadsOn("core", port); got != want || w.Role("core", port) != Edge {
			t.Errorf("%s: it leads on: %v, want %v, and it's %s", port, got, want, w.Role("core", port))
		}
	}
	for port, want := range map[string]bool{"crowded phone": true, "crowded access point": true, "lldp and cdp phone": true, "typed": true, "two phones": false, "phone and computer": false,
		"two access points": false, "phone and access point": false, "crowd": false} {
		if got := w.Assigned("core", port).Firm; got != want {
			t.Errorf("%s: whoever is there is plugged in: %v", port, got)
		}
	}
	for port, want := range map[string]bool{"now": true, "lately": true, "crowd": false, "typed": false, "lldp and cdp phone": false} {
		if got := w.Assigned("core", port).Unread; got != want {
			t.Errorf("%s: a switch that nobody reads is there: %v", port, got)
		}
	}
}

// If nobody could read a switch for a while, the first look after that can come before its neighbors have announced themselves again.
func TestNeighborsAfterAPowerCut(t *testing.T) {
	t.Parallel()
	before := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		read, last time.Time // before says when they were read before that
		want       bool
	}{
		"the first look after 70 minutes":  {before.Add(70 * time.Minute), before, true},
		"another protocol was read later":  {before.Add(70 * time.Minute), before.Add(-20 * time.Second), true},
		"the second look":                  {before.Add(70 * time.Minute), before.Add(-15 * time.Minute), false},
		"the second look within the hour":  {before.Add(15 * time.Minute), before.Add(-15 * time.Minute), true},
		"somebody else announces themself": {before.Add(80 * time.Minute), before, false},
	} {
		s := Switch{Device: "core", LinksRead: c.read, LinksBefore: before, Ports: []Port{{Name: "p"}}, Links: []Link{{Port: "p", Switch: true, Last: c.last}}}
		if name == "somebody else announces themself" {
			s.Links = append(s.Links, Link{Port: "p", Last: c.read})
		}
		if got := Wire([]Switch{s}).LeadsOn("core", "p"); got != c.want {
			t.Errorf("%s: it still leads on: %v", name, got)
		}
	}
}

// Two switches that share a LAG have one answer about it, whichever of them knows something. If a person says at one of them
// that hosts are plugged in there, it's that.
func TestSharedPortsThatLeadOn(t *testing.T) {
	t.Parallel()
	read := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		link, crowd, edge, phone string // which of the two
		leadsOn, byCrowd, firm   bool
	}{
		"a phone at the first, and a crowd at the second": {phone: "a", crowd: "b", firm: true},
		"a crowd at the first, and a phone at the second": {phone: "b", crowd: "a", firm: true},
		"a phone at the first, and a switch at the other": {phone: "a", link: "b", leadsOn: true},
		"nothing": {}, "the first hears a switch": {link: "a", leadsOn: true}, "the second does": {link: "b", leadsOn: true},
		"a crowd at the first": {crowd: "a", leadsOn: true, byCrowd: true}, "a crowd at the second": {crowd: "b", leadsOn: true, byCrowd: true},
		"a switch at one and a crowd at the other": {link: "a", crowd: "b", leadsOn: true},
		"typed at the first":                       {link: "b", crowd: "b", edge: "a", firm: true}, "typed at the second": {link: "a", crowd: "a", edge: "b", firm: true}, "typed where it's heard": {link: "a", edge: "a", firm: true},
	} {
		one := func(device, peer string) Switch {
			s := Switch{Device: device, LinksRead: read, Ports: []Port{{Name: "p", LAG: "lag"}, {Name: "lag", MLAG: 7}}, Peers: []string{peer}, Overrides: map[string]Role{}, Crowded: map[string]bool{"lag": c.crowd == device}}
			if c.link == device {
				s.Links = []Link{{Port: "p", Last: read, Switch: true}}
			}
			if c.phone == device {
				s.Links = append(s.Links, Link{Port: "p", Last: read, Access: true})
			}
			if c.edge == device {
				s.Overrides["lag"] = Edge
			}
			return s
		}
		w := Wire([]Switch{one("a", "b"), one("b", "a")})
		for _, device := range []string{"a", "b"} {
			for _, port := range []string{"p", "lag"} {
				if got := w.Assigned(device, port); got.LeadsOn != c.leadsOn || got.ByCrowd != c.byCrowd || got.Firm != c.firm {
					t.Errorf("%s: %s %s leads on: %v, by its crowd: %v, and hosts are plugged in: %v; want %v, %v, %v", name, device, port, got.LeadsOn, got.ByCrowd, got.Firm, c.leadsOn, c.byCrowd, c.firm)
				}
			}
		}
	}
}

func TestCrowding(t *testing.T) {
	t.Parallel()
	at := func(hours float64) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(hours * float64(time.Hour)))
	}
	r := func(hours float64, n int) Reading { return Reading{At: at(hours), Devices: n} }
	first := func(hours float64, n int) Reading { return Reading{At: at(hours), Devices: n, First: true} }
	cut := func(hours float64, n int) Reading { return Reading{At: at(hours), Devices: n, Cut: true} }
	open := func(hours float64, n, unread int) Reading { return Reading{At: at(hours), Devices: n, Unread: unread} }
	every := func(from, until float64, n int) (list []Reading) { // each hour
		for h := from; h <= until; h++ {
			list = append(list, r(h, n))
		}
		return list
	}
	maybe := func(since float64) Crowd { return Crowd{State: MaybeCrowd, Since: at(since)} }
	is := func(since float64) Crowd { return Crowd{State: IsCrowd, Since: at(since)} }
	sure := func(since, sure float64) Crowd { return Crowd{State: IsCrowd, Since: at(since), Sure: at(sure)} }
	const never = -1000 // the switch tells about links, and the port has never lost it
	yes := []Reading{r(0, 8), r(1, 8)}
	and := func(more ...Reading) []Reading { return slices.Concat(yes, more) }
	for name, c := range map[string]struct {
		was      Crowd
		readings []Reading
		link     float64 // since when there's one, or 0 if the switch doesn't tell
		want     Crowd
		over     bool // because of the link
	}{
		"nobody":                                {},
		"seven":                                 {readings: []Reading{r(0, 7), r(1, 7)}},
		"eight once":                            {readings: []Reading{r(0, 1), r(1, 8)}, want: maybe(1)},
		"eight twice":                           {readings: yes, want: is(0)},
		"eight, and then few":                   {readings: []Reading{r(0, 8), r(1, 7)}},
		"eight, and then nobody knows":          {readings: []Reading{r(0, 8), open(1, 5, 5)}, want: maybe(0)},
		"nobody knows, and then eight":          {readings: []Reading{r(0, 8), open(1, 5, 5), r(2, 10)}, want: is(0)},
		"four, and four that are old":           {readings: []Reading{open(0, 4, 4), open(1, 4, 4)}},
		"eight at the first look":               {readings: []Reading{first(0, 8)}, want: sure(0, 0)},
		"few for less than a day":               {readings: and(every(2, 25, 3)...), want: is(0)},
		"few for a day":                         {readings: and(every(2, 26, 3)...)},
		"few for a weekend, but with its link":  {readings: and(every(2, 60, 0)...), link: never, want: is(0)},
		"four in between":                       {readings: slices.Concat(yes, every(2, 14, 3), every(15, 15, 4), every(16, 39, 3)), want: is(0)},
		"nobody knows for a while":              {readings: slices.Concat(yes, every(2, 14, 3), []Reading{open(15, 3, 3)}, every(16, 26, 3)), want: is(0)},
		"nobody read it for a day":              {readings: and(r(25.5, 3), r(26.5, 3)), want: is(0)},
		"few, and then no reading":              {readings: and(r(2, 3), r(30, 3)), want: is(0)},
		"since before what's kept":              {was: is(-100), readings: []Reading{r(0, 5), r(10, 3)}, want: is(-100)},
		"since before, and few for a day":       {was: is(-100), readings: every(0, 24, 3)},
		"no link, and all back in 40 minutes":   {readings: and(cut(2, 1), r(2.3, 5), r(2.6, 8), r(3.5, 1)), link: 2, want: sure(0, 2.6)},
		"no link, and few before the hour":      {readings: and(cut(2, 1), r(2.5, 1)), link: 2, want: is(0)},
		"no link, and few after an hour":        {readings: and(cut(2, 1), r(3, 1)), link: 2, over: true},
		"no link, and five stay":                {readings: and(cut(2, 5), r(3, 5), r(4, 5)), link: 2, want: is(0)},
		"no link, five, and few later":          {readings: and(cut(2, 5), r(3, 5), r(4, 3)), link: 2, over: true},
		"no link between two with eight":        {readings: []Reading{r(0, 8), cut(1, 8)}, link: 1, want: maybe(1)},
		"no link long ago, and few on a Sunday": {was: sure(-300, -200), readings: every(0, 47, 1), link: -201, want: sure(-300, -200)},
		"no link before what's kept, and few":   {was: is(-300), readings: every(0, 47, 1), link: -2, over: true},
		"no link before what's kept, and many":  {was: is(-300), readings: []Reading{r(0, 9), r(1, 2)}, link: -2, want: sure(-300, 0)},
		"no link a second time":                 {was: sure(-300, -200), readings: []Reading{r(0, 2), r(1, 2), cut(2, 2), r(3, 2)}, link: 2, over: true},
	} {
		var linked, from time.Time
		if c.link != 0 && c.link != never {
			linked = at(c.link)
		}
		if c.over {
			from = linked
		}
		got, since := Crowding(c.was, c.readings, c.link != 0, linked)
		if got != c.want || !since.Equal(from) {
			t.Errorf("%s: %v, since %v, want %v, %v", name, got, since, c.want, from)
		}
	}

	// Where a reading is said to change nothing, it doesn't.
	for _, was := range []Crowd{{}, maybe(0), is(0), sure(0, 0), sure(0, 6)} {
		for _, link := range []float64{0, never, 5} {
			for n := range 12 {
				var linked time.Time
				if link == 5 {
					linked = at(link)
				}
				if got, _ := Crowding(was, []Reading{r(7, n)}, link != 0, linked); was.Settled(n, link != 0, linked) && got != was {
					t.Errorf("%d devices make %v of %v, with a link since %v", n, got, was, link)
				}
			}
		}
	}
	for _, c := range []struct {
		was     Crowd
		devices int
		linked  time.Time
	}{{Crowd{}, 8, time.Time{}}, {maybe(0), 8, time.Time{}}, {maybe(0), 1, time.Time{}}, {is(0), 8, at(5)}, {is(0), 1, at(5)}, {sure(0, 1), 1, at(5)}} {
		if c.was.Settled(c.devices, true, c.linked) {
			t.Errorf("%d devices would change nothing about %v, with a link since %v", c.devices, c.was, c.linked)
		}
	}
	if is(0).Settled(3, false, time.Time{}) || !is(0).Settled(4, false, time.Time{}) {
		t.Error("without word of links, only few devices can end it")
	}
}

// One round can be of several tables, one for each VLAN. What a table had that couldn't be read then is only noted.
func TestCounts(t *testing.T) {
	t.Parallel()
	at := func(minutes float64) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(minutes * float64(time.Minute)))
	}
	run := func(table string, h byte, first, last float64) TableRun {
		return TableRun{Table: table, MAC: identity.MAC{0, 0, 0x5e, 0, 0, h}, Span: Span{First: at(first), Last: at(last)}}
	}
	still := func(r TableRun) TableRun { r.Open = true; return r }
	never := func(time.Time) bool { return false }
	runs := []TableRun{still(run("30", 1, 0, 20)), run("30", 2, 0, 0), still(run("40", 1, 0.5, 0.5)), still(run("40", 3, 0.5, 0.5)), still(run("30", 4, 10, 20))}
	polls := map[string][]time.Time{"30": {at(0), at(10), at(20)}, "40": {at(0.5)}, "50": {at(0), at(2), at(10), at(12)}}
	got := Counts(runs, nil, polls, nil, at(0), func(a time.Time) bool { return a.Equal(at(0)) })
	want := []Reading{{At: at(0), Until: at(0.5), Devices: 3, First: true}, {At: at(10), Until: at(10), Devices: 2, Unread: 1}, {At: at(20), Until: at(20), Devices: 2, Unread: 1}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for since, want := range map[float64]int{5: 1, 10: 1, 0: -1, 30: -1} { // the first one after a loss of link
		got := Counts(runs, nil, polls, nil, at(since), never)
		if n := slices.IndexFunc(got, func(r Reading) bool { return r.Cut }); n != want {
			t.Errorf("with a link since %v minutes, there are %v", since, got)
		}
	}
	// 25 VLANs take 75 seconds, every five minutes. A device in each of them, ten in one, or a sparse trunk across the first and last VLAN.
	polls = map[string][]time.Time{}
	var trunk, one, sparse, shared []TableRun
	for vlan := range 25 {
		table := fmt.Sprint(vlan)
		for round := range 3 {
			polls[table] = append(polls[table], at(float64(round*5)+float64(vlan)*0.05))
		}
		trunk = append(trunk, still(run(table, byte(vlan), float64(vlan)*0.05, 10+float64(vlan)*0.05)))
		one = append(one, still(run("7", byte(vlan), 0.35, 10.35)))
	}
	for h := range 5 {
		sparse = append(sparse, still(run("0", byte(h), 0, 10)), still(run("24", byte(5+h), 1.2, 11.2)))
	}
	// One address present in two tables across every round is still counted once per round.
	shared = []TableRun{still(run("0", 1, 0, 10)), still(run("1", 1, 0.05, 10.05))}
	for what, runs := range map[string][]TableRun{"in all of them": trunk, "in one": one} {
		got := Counts(runs, nil, polls, nil, time.Time{}, never)
		if len(got) != 3 || slices.ContainsFunc(got, func(r Reading) bool { return r.Devices != 25 || r.Unread != 0 }) {
			t.Errorf("devices %s give %v", what, got)
		}
	}
	if got := Counts(sparse, nil, polls, nil, time.Time{}, never); len(got) != 3 || slices.ContainsFunc(got, func(r Reading) bool { return r.Devices != 10 || r.Unread != 0 }) {
		t.Errorf("sparse trunk gives %v", got)
	}
	if got := Counts(shared, nil, polls, nil, time.Time{}, never); len(got) != 3 || slices.ContainsFunc(got, func(r Reading) bool { return r.Devices != 1 || r.Unread != 0 }) {
		t.Errorf("one address in two tables gives %v", got)
	}
	if got := Counts(nil, []TableRun{still(run("", 1, 5, 5))}, map[string][]time.Time{"": {at(5), at(10)}}, nil, time.Time{}, never); len(got) != 2 || got[0].Devices != 1 || got[1].Devices != 0 {
		t.Errorf("the same reading of the other end must not count twice: %v", got)
	}
	// Two switches share a LAG, and are read at different times. Each has some of the devices, and both have the first.
	polls = map[string][]time.Time{"": {at(0), at(5), at(10)}}
	mine := []TableRun{run("", 1, 0, 10), run("", 2, 0, 10), run("", 3, 0, 5)}
	theirs := []TableRun{still(run("", 1, -3, 7)), still(run("", 4, 2, 7)), run("", 5, -3, 2)}
	for i, want := range []int{4, 4, 3} {
		if got := Counts(mine, theirs, polls, nil, time.Time{}, never); len(got) != 3 || got[i].Devices != want {
			t.Errorf("on a LAG that two share, there are %v, want %d in number %d", got, want, i)
		}
	}
	if got := Counts(nil, theirs, polls, nil, time.Time{}, never); len(got) != 3 || got[1].Devices != 2 {
		t.Errorf("if only the other one has any, there are %v", got)
	}
	for mac, want := range map[identity.MAC]bool{{0, 0, 0x5e, 0, 0, 1}: true, {0, 0x50, 0x56, 0, 0, 1}: false, {0x52, 0x54, 0, 0, 0, 1}: false, {2, 0x42, 0xac, 0, 0, 1}: false} {
		if CountsAsOne(mac) != want {
			t.Errorf("%v counts: %v", mac, !want)
		}
	}
}

// An uplink of a big network: 5,000 addresses, and a table every five minutes for two days.
func BenchmarkCounts(b *testing.B) {
	at := func(n int) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(n) * 5 * time.Minute)
	}
	polls := map[string][]time.Time{}
	for n := range 576 {
		polls[""] = append(polls[""], at(n))
	}
	var runs []TableRun
	for h := range 5000 {
		runs = append(runs, TableRun{MAC: identity.MAC{0, 0, 0x5e, 0x10, byte(h >> 8), byte(h)}, Span: Span{First: at(h % 300), Last: at(575)}})
	}
	for b.Loop() {
		if got := Counts(runs, nil, polls, nil, time.Time{}, func(time.Time) bool { return false }); got[575].Devices != 5000 {
			b.Fatal(got[575])
		}
	}
}
