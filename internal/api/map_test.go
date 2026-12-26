package api

import (
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

var mapTime = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// mapSwitches are switches of one site, by ID.
func mapSwitches(ids ...string) *mapInput {
	in := &mapInput{site: &apiv1.Named{Id: "hq", Name: "HQ"}}
	for _, id := range ids {
		d := mapDevice{id: id, name: "Switch " + id, device: &apiv1.Named{Id: id + "-dev"}, lastSeen: &mapTime, switching: true, site: &apiv1.Named{Id: "hq"}}
		in.devices = append(in.devices, d)
	}
	return in
}

func (in *mapInput) hears(device, port, protocol, remote, remotePort string, current bool) *mapTalker {
	last := mapTime
	if !current {
		last = last.Add(-24 * time.Hour)
	}
	in.talkers = append(in.talkers, mapTalker{
		device: device, port: port, protocol: protocol, remote: remote, remotePort: remotePort, first: mapTime.Add(-100 * time.Hour), current: current,
		neighbor: neighbor{lastSeen: last, by: &apiv1.InfrastructureSuggestion_Sighting{}, id: remote},
	})
	return &in.talkers[len(in.talkers)-1]
}

// carry puts the addresses of others into a device's forwarding table.
func (in *mapInput) carry(device, port string, others ...string) {
	for _, o := range others {
		in.carries = append(in.carries, mapCarry{device, port, o})
	}
}

// stranger is somebody that nobody polls.
func (in *mapInput) stranger(device, port, protocol, mac, remotePort, name string, capabilities ...string) *mapTalker {
	t := in.hears(device, port, protocol, "", remotePort, true)
	t.mac, _ = net.ParseMAC(mac)
	t.name, t.capabilities, t.id = name, capabilities, mac
	return t
}

// drawn writes the links of a map, such as "d-a 1 = d-b 2 lldp x1". A single dash means that only one
// end says so, and a tilde that it's over.
func drawn(m *apiv1.GetTopologyResponse) string {
	var out []string
	for _, l := range m.GetLinks() {
		end := func(e *apiv1.TopologyLink_End) string {
			s := e.GetNodeId()
			if strings.HasPrefix(s, "u-") {
				s = "u"
			}
			s += " " + or(e.GetPort(), "?")
			if len(e.GetMembers()) > 0 {
				s += fmt.Sprint(e.GetMembers())
			}
			return s
		}
		sign := "="
		if l.GetSeen() == apiv1.TopologyLink_SEEN_ONE_END {
			sign = "-"
		}
		if !l.GetCurrent() {
			sign = "~"
		}
		out = append(out, fmt.Sprintf("%s %s %s %s x%d", end(l.GetA()), sign, end(l.GetB()), strings.Join(l.GetSources(), "+"), l.GetCables()))
	}
	return strings.Join(out, "; ")
}

func TestMapLinks(t *testing.T) {
	t.Parallel()
	const mac = "00:00:5e:00:53:01"
	for _, tt := range []struct {
		what string
		make func(*mapInput)
		want string
	}{
		{"both ends", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "2", true)
			in.hears("b", "2", "cdp", "a", "1", true)
		}, "d-a 1 = d-b 2 cdp+lldp x1"},
		{"one end", func(in *mapInput) { in.hears("b", "2", "lldp", "a", "1", true) }, "d-a 1 - d-b 2 lldp x1"},
		{"one end doesn't know the port", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "2", true)
			in.hears("b", "2", "lldp", "a", "", true)
		}, "d-a 1 = d-b 2 lldp x1"},
		{"nobody knows the port", func(in *mapInput) { in.hears("a", "1", "lldp", "b", "", true) }, "d-a 1 - d-b ? lldp x1"},
		{"it's over", func(in *mapInput) { in.hears("a", "1", "lldp", "b", "2", false) }, "d-a 1 ~ d-b 2 lldp x1"},
		{"over for one end", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "2", true)
			in.hears("b", "2", "lldp", "a", "1", false)
		}, "d-a 1 - d-b 2 lldp x1"},
		{"a LAG that lost a cable", func(in *mapInput) {
			for _, p := range []string{"1", "2", "3"} {
				in.ports = append(in.ports, mapPort{device: "a", name: p, lag: "lag1", speed: 1000}, mapPort{device: "b", name: "x" + p, lag: "po9"})
				in.hears("a", p, "lldp", "b", "x"+p, p != "3")
				in.hears("b", "x"+p, "lldp", "a", p, p != "3")
			}
		}, "d-a lag1[1 2] = d-b po9[x1 x2] lldp x2"},
		{"a LAG with a cable to each of two switches", func(in *mapInput) {
			in.ports = []mapPort{{device: "a", name: "1", lag: "lag1"}, {device: "a", name: "2", lag: "lag1"}}
			in.hears("a", "1", "lldp", "b", "23", true)
			in.hears("a", "2", "lldp", "c", "23", true)
			in.hears("b", "23", "lldp", "a", "1", true)
			in.hears("c", "23", "lldp", "a", "2", true)
			in.carry("b", "23", "a", "c")
			in.carry("c", "23", "a", "b")
		}, "d-a lag1[1] = d-b 23 lldp x1; d-a lag1[2] = d-c 23 lldp x1"},
		{"only one end says so, and others are behind that one", func(in *mapInput) {
			in.hears("b", "32", "edp", "a", "20", true)
			in.carry("a", "20", "b", "c")
			in.carry("b", "32", "a")
			in.carry("b", "1", "c")
			in.carry("c", "1", "a", "b")
		}, "d-b 32 - d-a 20 edp x1; d-b 1 - d-c 1 forwarding x1"},
		{"a stranger on a LAG, over both protocols", func(in *mapInput) {
			for _, p := range []string{"1", "2"} {
				in.ports = append(in.ports, mapPort{device: "a", name: p, lag: "lag1"})
				in.stranger("a", p, "lldp", mac, "gi"+p, "core", "bridge")
				in.stranger("a", p, "cdp", mac, "GigabitEthernet"+p, "core", "bridge")
			}
		}, "d-a lag1[1 2] - u ?[gi1 gi2] cdp+lldp x2"},
		{"a stranger between two", func(in *mapInput) {
			in.stranger("a", "1", "lldp", mac, "7", "core", "bridge")
			in.stranger("b", "1", "lldp", mac, "8", "core", "bridge")
		}, "d-a 1 - u 7 lldp x1; d-b 1 - u 8 lldp x1"},
		{"a phone", func(in *mapInput) { in.stranger("a", "1", "lldp", mac, "1", "phone", "bridge", "telephone") }, ""},
		{"only in the tables", func(in *mapInput) {
			in.carry("a", "1", "b")
			in.carry("b", "2", "a")
		}, "d-a 1 - d-b 2 forwarding x1"},
		{"in the tables of one", func(in *mapInput) { in.carry("a", "1", "b") }, "d-a 1 - d-b ? forwarding x1"},
		{"two of them in the table of a LAG", func(in *mapInput) {
			in.ports = []mapPort{{device: "a", name: "1", lag: "lag1"}, {device: "a", name: "2", lag: "lag1"}}
			in.carry("a", "1", "b")
			in.carry("a", "2", "c")
		}, ""},
		{"two ports that lead to one", func(in *mapInput) {
			in.carry("a", "1", "b")
			in.carry("a", "2", "b")
			in.carry("b", "9", "a")
		}, "d-a 1 - d-b 9 forwarding x1; d-a 2 - d-b 9 forwarding x1"},
		{"the same from the other side", func(in *mapInput) {
			in.carry("b", "1", "a")
			in.carry("b", "2", "a")
			in.carry("a", "9", "b")
		}, "d-a 9 - d-b 1 forwarding x1; d-a 9 - d-b 2 forwarding x1"},
		{"one behind the other", func(in *mapInput) {
			in.carry("a", "1", "b", "c")
			in.carry("b", "1", "a")
			in.carry("b", "2", "c")
			in.carry("c", "1", "a", "b")
		}, "d-b 1 - d-a 1 forwarding x1; d-b 2 - d-c 1 forwarding x1"},
		{"one that several others are behind, on both sides", func(in *mapInput) {
			in.carry("a", "1", "b", "e")
			in.carry("a", "2", "c", "d")
			in.carry("b", "1", "a", "c", "d")
			in.carry("b", "2", "e")
			in.carry("c", "1", "a", "b", "e")
			in.carry("c", "2", "d")
			in.carry("d", "1", "a", "b", "c", "e")
			in.carry("e", "1", "a", "b", "c", "d")
		}, "d-a 1 - d-b 1 forwarding x1; d-a 2 - d-c 1 forwarding x1; d-b 2 - d-e 1 forwarding x1; d-c 2 - d-d 1 forwarding x1"},
		{"one in between that the others have lost", func(in *mapInput) {
			in.carry("a", "1", "b")
			in.carry("b", "1", "a")
			in.carry("c", "1", "a")
			in.carry("c", "2", "b")
		}, "d-c 1 - d-a ? forwarding x1; d-c 2 - d-b ? forwarding x1"},
		{"one that was in between, and is off", func(in *mapInput) {
			in.devices[2].stale = true
			in.carry("a", "1", "b")
			in.carry("b", "1", "a")
			in.carry("c", "1", "a")
			in.carry("c", "2", "b")
		}, "d-a 1 - d-b 1 forwarding x1; d-a ? ~ d-c 1 forwarding x1; d-b ? ~ d-c 2 forwarding x1"},
		{"one that has both of them behind the same port", func(in *mapInput) {
			in.carry("a", "1", "b")
			in.carry("b", "1", "a")
			in.carry("c", "1", "a", "b")
		}, "d-a 1 - d-b 1 forwarding x1"},
		{"a router with a leg on each", func(in *mapInput) {
			in.devices[2].switching = false
			in.carry("a", "1", "b", "c")
			in.carry("a", "9", "c")
			in.carry("b", "1", "a", "c")
			in.carry("b", "9", "c")
		}, "d-a 1 - d-b 1 forwarding x1"},
		{"a router that hangs off something in between", func(in *mapInput) {
			in.devices[2].switching = false
			in.carry("a", "1", "b", "c")
			in.carry("b", "1", "a", "c")
		}, ""},
		{"a ring that's cut elsewhere in another VLAN", func(in *mapInput) {
			in.carry("a", "1", "b", "c")
			in.carry("a", "2", "c")
			in.carry("b", "1", "a", "c")
			in.carry("b", "2", "c")
			in.carry("c", "1", "a", "b")
			in.carry("c", "2", "a", "b")
		}, "d-c ? - d-a 2 forwarding x1; d-c ? - d-b 2 forwarding x1"},
		{"two cables between the same two", func(in *mapInput) {
			in.carry("a", "1", "b")
			in.carry("a", "2", "b")
			in.carry("b", "1", "a")
			in.carry("b", "2", "a")
		}, "d-a 1 - d-b ? forwarding x1; d-a 2 - d-b ? forwarding x1"},
		{"announced, but not on which port", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "", true)
			in.carry("b", "2", "a")
		}, "d-a 1 - d-b ? lldp x1"},
		{"announced the other way, but not on which port", func(in *mapInput) {
			in.hears("b", "2", "lldp", "a", "", true)
			in.carry("a", "1", "b")
		}, "d-a ? - d-b 2 lldp x1"},
		{"was announced, but not on which port", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "", false)
			in.carry("b", "2", "a")
		}, "d-a ? - d-b 2 forwarding x1; d-a 1 ~ d-b ? lldp x1"},
		{"somebody else announces itself in between", func(in *mapInput) {
			in.stranger("a", "1", "lldp", mac, "7", "core", "bridge")
			in.carry("a", "1", "b")
			in.carry("b", "1", "a")
		}, "d-a 1 - u 7 lldp x1"},
		{"one that's off, and the other doesn't hear it", func(in *mapInput) {
			in.devices[0].stale = true
			in.hears("a", "1", "lldp", "b", "2", true)
			in.carry("a", "3", "b")
		}, "d-a 1 ~ d-b 2 lldp x1; d-a 3 ~ d-b ? forwarding x1"},
		{"one that's off, and the other still hears it", func(in *mapInput) {
			in.devices[0].stale = true
			in.hears("a", "1", "lldp", "b", "2", true)
			in.hears("b", "2", "lldp", "a", "", true)
		}, "d-a 1 = d-b 2 lldp x1"},
		{"one that's off, and the other hears it elsewhere now", func(in *mapInput) {
			in.devices[1].stale = true
			in.hears("a", "1", "lldp", "b", "2", true)
			in.hears("b", "1", "lldp", "a", "1", true)
		}, "d-a 1 - d-b 2 lldp x1; d-a 1 ~ d-b 1 lldp x1"},
		{"both are off", func(in *mapInput) {
			in.devices[0].stale, in.devices[1].stale = true, true
			in.hears("a", "1", "lldp", "b", "2", true)
		}, "d-a 1 - d-b 2 lldp x1"},
		{"one that's off, and nobody polls the other", func(in *mapInput) {
			in.devices[0].stale = true
			in.stranger("a", "1", "lldp", mac, "7", "core", "bridge")
		}, "d-a 1 - u 7 lldp x1"},
		{"neither knows the other's port", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "", true)
			in.hears("b", "2", "cdp", "a", "", true)
		}, "d-a 1 = d-b 2 cdp+lldp x1"},
		{"neither knows the other's port, and there are two", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "", true)
			in.hears("a", "3", "lldp", "b", "", true)
			in.hears("b", "2", "lldp", "a", "", true)
		}, "d-a ? - d-b 2 lldp x1; d-a 1 - d-b ? lldp x1; d-a 3 - d-b ? lldp x1"},
		{"neither knows the other's port, and one was elsewhere before", func(in *mapInput) {
			in.hears("a", "1", "lldp", "b", "", true)
			in.hears("a", "3", "lldp", "b", "", false)
			in.hears("b", "2", "lldp", "a", "", true)
		}, "d-a 1 = d-b 2 lldp x1; d-a 3 ~ d-b ? lldp x1"},
		{"an old name for a stranger's port, from a later look", func(in *mapInput) {
			in.stranger("a", "1", "lldp", mac, "7", "core", "bridge")
			old := in.stranger("a", "1", "cdp", mac, "Port 7", "core", "bridge")
			old.current, old.lastSeen = false, mapTime.Add(time.Minute)
		}, "d-a 1 - u 7 cdp+lldp x1"},
		{"a stranger's port that was on another cable of the LAG", func(in *mapInput) {
			in.ports = []mapPort{{device: "a", name: "1", lag: "lag1"}, {device: "a", name: "2", lag: "lag1"}}
			in.stranger("a", "1", "lldp", mac, "7", "core", "bridge")
			old := in.stranger("a", "2", "lldp", mac, "7", "core", "bridge")
			old.current, old.lastSeen = false, mapTime.Add(-time.Hour)
		}, "d-a lag1[1] - u 7 lldp x1"},
		{"announced, so the tables don't matter", func(in *mapInput) {
			in.carry("a", "1", "b")
			in.hears("a", "1", "lldp", "b", "2", true)
		}, "d-a 1 - d-b 2 lldp x1"},
		{"itself", func(in *mapInput) { in.hears("a", "1", "lldp", "a", "2", true) }, ""},
	} {
		in := mapSwitches("a", "b", "c", "d", "e")
		tt.make(in)
		if got := drawn(drawMap(in)); got != tt.want {
			t.Errorf("%s: got  %s\nwant %s", tt.what, got, tt.want)
		}
	}
}

// Switches that announce nothing, on a core that nobody polls: each has the addresses of the others on
// its uplink. No cable goes from any of them to another, whatever they're called.
func TestMapSilentCore(t *testing.T) {
	t.Parallel()
	for _, ids := range [][]string{{"a", "b", "c"}, {"a", "c", "b"}, {"b", "a", "c"}, {"b", "c", "a"}, {"c", "a", "b"}, {"c", "b", "a"}} {
		in := mapSwitches("a", "b", "c")
		in.carry(ids[0], "up1", ids[1], ids[2])
		in.carry(ids[1], "up2", ids[0], ids[2])
		in.carry(ids[2], "up3", ids[0], ids[1])
		if got := drawn(drawMap(in)); got != "" {
			t.Errorf("%v: the map has %s", ids, got)
		}
		// Once somebody polls the core, it knows which is which.
		core := mapSwitches("x")
		in.devices = append(in.devices, core.devices...)
		for i, id := range ids {
			in.carry("x", fmt.Sprint(i+1), id)
			in.carry(id, fmt.Sprint("up", i+1), "x")
		}
		want := map[string]bool{}
		for i, id := range ids {
			want[fmt.Sprintf("d-x %d - d-%s up%d forwarding x1", i+1, id, i+1)] = true
		}
		for _, l := range strings.Split(drawn(drawMap(in)), "; ") {
			if !want[l] {
				t.Errorf("%v: with the core, the map has %s", ids, l)
			}
			delete(want, l)
		}
		if len(want) > 0 {
			t.Errorf("%v: with the core, %v is missing", ids, want)
		}
	}
}

// If there isn't room for everything, no switch goes without, and each says what's missing.
func TestMapShares(t *testing.T) {
	t.Parallel()
	const switches, ports = 200, 48
	ids := make([]string, switches)
	for i := range ids {
		ids[i] = fmt.Sprintf("s%03d", i)
	}
	in := mapSwitches(ids...)
	for i, id := range ids {
		many := ports
		if i == 0 {
			many = 2 // what it doesn't need is for the others
		}
		for p := range many {
			in.counts = append(in.counts, mapCount{id, fmt.Sprint("p", p), -1, uint32(1 + p%7)}) //nolint:gosec // it's small
			for v := range 30 {
				in.counts = append(in.counts, mapCount{id, fmt.Sprint("p", p), v + 1, 1})
			}
		}
		for v := range 30 {
			in.counts = append(in.counts, mapCount{id, "", v + 1, uint32(many)}) //nolint:gosec // it's small
		}
	}
	all, vlans := 0, 0
	for _, n := range drawMap(in).GetNodes() {
		want := (maxMapPorts - 2) / (switches - 1)
		if n.GetNodeId() == "d-s000" {
			want = 2
		}
		if len(n.GetPorts()) != want || want > 2 && len(n.GetPorts())+int(n.GetMorePorts()) != ports || len(n.GetVlans()) != 30 || n.GetMoreVlans() != 0 {
			t.Errorf("%s has %d ports and %d more, and %d VLANs and %d more", n.GetNodeId(), len(n.GetPorts()), n.GetMorePorts(), len(n.GetVlans()), n.GetMoreVlans())
		}
		for _, p := range n.GetPorts() {
			if want > 2 && p.GetDevices() < 4 {
				t.Errorf("%s has %s, which isn't one of its busiest", n.GetNodeId(), p.GetPort())
			}
			if len(p.GetVlans())+int(p.GetMoreVlans()) != 30 {
				t.Errorf("%s has %d VLANs on %s and %d more", n.GetNodeId(), len(p.GetVlans()), p.GetPort(), p.GetMoreVlans())
			}
			vlans += len(p.GetVlans())
		}
		all += len(n.GetPorts())
	}
	if all > maxMapPorts || all < maxMapPorts*9/10 || vlans > maxMapPortVLANs || vlans < maxMapPortVLANs*7/10 {
		t.Errorf("there are %d ports, with %d VLANs", all, vlans)
	}
}

func TestShare(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		wanted     []int
		room, want int
	}{
		{nil, 10, 0}, {[]int{3, 4}, 10, 4}, {[]int{5, 5}, 10, 5}, {[]int{9, 9}, 10, 5}, {[]int{100, 1, 100}, 11, 5}, {[]int{1, 1, 1}, 2, 0},
	} {
		if got := share(tt.wanted, tt.room); got != tt.want {
			t.Errorf("%v share %d: up to %d each, want %d", tt.wanted, tt.room, got, tt.want)
		}
	}
}

// A switch has all of its VLANs, also those that didn't fit on its ports.
func TestMapVLANsOfASwitch(t *testing.T) {
	t.Parallel()
	in := mapSwitches("a")
	in.vlans = map[string]map[int]string{"a": {maxPortVLANs + 3: "guests"}}
	in.counts = append(in.counts, mapCount{"a", "", -1, 9}, mapCount{"a", "1", -1, 9}, mapCount{"a", "", 0, 1}, mapCount{"a", "1", 0, 9})
	for v := range maxPortVLANs + 3 {
		in.counts = append(in.counts, mapCount{"a", "", v + 1, uint32(9)}, mapCount{"a", "1", v + 1, uint32(100 - v)}) //nolint:gosec // it's small
	}
	a := drawMap(in).GetNodes()[0]
	last := a.GetVlans()[len(a.GetVlans())-1]
	if len(a.GetVlans()) != maxPortVLANs+4 || a.GetMoreVlans() != 0 || a.GetVlans()[0].Vlan != nil || last.GetVlan() != maxPortVLANs+3 || last.GetName() != "guests" ||
		last.GetDevices() != 9 || last.GetQuery() != "switch:a-dev vlan:23" || a.GetDevices() != 9 {
		t.Errorf("the switch has %d VLANs and %d more, the last is %v", len(a.GetVlans()), a.GetMoreVlans(), last)
	}
	if p := a.GetPorts()[0]; len(p.GetVlans()) != maxPortVLANs || p.GetMoreVlans() != 4 {
		t.Errorf("its port has %d VLANs and %d more", len(p.GetVlans()), p.GetMoreVlans())
	}
}

func TestMapLimits(t *testing.T) {
	t.Parallel()
	in := mapSwitches("a")
	const many = maxMapNodes + 20
	for i := range many {
		in.stranger("a", fmt.Sprint(i), "lldp", fmt.Sprintf("00:00:5e:00:%02x:%02x", i/256, i%256), "1", fmt.Sprintf("ap%04d", i), "wlan_access_point")
	}
	for i := range maxMapPorts + 7 {
		in.counts = append(in.counts, mapCount{"a", fmt.Sprintf("p%d", i), -1, uint32(1 + i%3)}) //nolint:gosec // it's small
	}
	for i := range maxMapVLANs + 5 {
		in.counts = append(in.counts, mapCount{"", "", i, uint32(i)}, mapCount{"a", "p0", i, uint32(i)}) //nolint:gosec // it's small
	}
	m := drawMap(in)
	if len(m.GetNodes()) != maxMapNodes || m.GetMoreNodes() != 21 || len(m.GetLinks()) != maxMapNodes-1 || m.GetMoreLinks() != 21 {
		t.Errorf("%d nodes and %d more, %d links and %d more", len(m.GetNodes()), m.GetMoreNodes(), len(m.GetLinks()), m.GetMoreLinks())
	}
	if a := m.GetNodes()[0]; a.GetNodeId() != "d-a" || len(a.GetPorts()) != maxMapPorts || a.GetMorePorts() != 7 {
		t.Errorf("%s has %d ports and %d more", a.GetNodeId(), len(a.GetPorts()), a.GetMorePorts())
	}
	if v := m.GetVlans(); len(v) != maxMapVLANs || m.GetMoreVlans() != 5 || v[0].GetVlan() != 5 || v[0].GetQuery() != "site:hq vlan:5" {
		t.Errorf("%d VLANs and %d more, the first is %v", len(v), m.GetMoreVlans(), v[0])
	}
}

// However many VLANs there are on however many ports, it all has to fit into a browser.
func TestMapWeight(t *testing.T) {
	t.Parallel()
	count := func(ports, vlans int) (most, together int) {
		in := mapSwitches("a")
		for p := range ports {
			in.counts = append(in.counts, mapCount{"a", fmt.Sprint("p", p), -1, 1})
			for v := range vlans {
				in.counts = append(in.counts, mapCount{"a", fmt.Sprint("p", p), v + 1, 1})
			}
		}
		for _, p := range drawMap(in).GetNodes()[0].GetPorts() {
			most, together = max(most, len(p.GetVlans())), together+len(p.GetVlans())
		}
		return most, together
	}
	if most, together := count(100, 30); most != maxPortVLANs || together != 100*maxPortVLANs {
		t.Errorf("a few ports have up to %d VLANs, %d together", most, together)
	}
	if most, together := count(maxMapPorts, 30); most != maxMapPortVLANs/maxMapPorts || together > maxMapPortVLANs {
		t.Errorf("many ports have up to %d VLANs, %d together", most, together)
	}
}

// Whatever is wired to whatever, and whoever doesn't hear whom, doesn't know the other's port, or is off:
// each cable is in just one link, the link says who hears it, and the order in which everything was read
// changes nothing.
func TestPropertyMap(t *testing.T) {
	t.Parallel()
	property(t, 1000, func(t *testing.T, r *rand.Rand) {
		w := &wires{r: r, want: map[string]bool{}}
		w.announced([]string{"a", "b", "c", "d", "e"}[:2+r.IntN(4)])
		w.silent()
		m := drawMap(w.in)
		nodes := map[string]bool{}
		for _, n := range m.GetNodes() {
			nodes[n.GetNodeId()] = true
			if (n.GetOtherSite() != nil) != (w.away && n.GetNodeId() == "d-a") {
				t.Errorf("%s is at %v", n.GetNodeId(), n.GetOtherSite())
			}
		}
		for _, l := range m.GetLinks() {
			if !nodes[l.GetA().GetNodeId()] || !nodes[l.GetB().GetNodeId()] {
				t.Errorf("an end of %v isn't there", l)
			}
			got := oneLink(l, l.GetA(), l.GetB())
			if !w.want[got] {
				got = oneLink(l, l.GetB(), l.GetA())
			}
			if !w.want[got] {
				t.Errorf("there's no such link as %s", got)
			}
			delete(w.want, got)
		}
		for l := range w.want {
			t.Errorf("%s is missing", l)
		}
		for range 3 {
			r.Shuffle(len(w.in.talkers), func(a, b int) { w.in.talkers[a], w.in.talkers[b] = w.in.talkers[b], w.in.talkers[a] })
			r.Shuffle(len(w.in.ports), func(a, b int) { w.in.ports[a], w.in.ports[b] = w.in.ports[b], w.in.ports[a] })
			r.Shuffle(len(w.in.carries), func(a, b int) { w.in.carries[a], w.in.carries[b] = w.in.carries[b], w.in.carries[a] })
			slices.Reverse(w.in.devices)
			if diff := cmp.Diff(m, drawMap(w.in), protocmp.Transform()); diff != "" {
				t.Errorf("in another order (-want +got):\n%s", diff)
			}
		}
	})
}

// wires is a made-up network, and the links that its map should have.
type wires struct {
	r    *rand.Rand
	in   *mapInput
	away bool // a is at another site
	next int
	want map[string]bool
}

// oneLink writes a link from one end to the other.
func oneLink(l *apiv1.TopologyLink, a, b *apiv1.TopologyLink_End) string {
	end := func(e *apiv1.TopologyLink_End) string { return e.GetNodeId() + " " + or(e.GetPort(), "?") }
	how := "announced"
	if slices.Equal(l.GetSources(), []string{forwarding}) {
		how = forwarding
	}
	return describe(end(a), end(b), how, int(l.GetCables()), l.GetSeen() == apiv1.TopologyLink_SEEN_BOTH_ENDS, l.GetCurrent())
}

func describe(a, b, how string, cables int, both, current bool) string {
	return fmt.Sprintf("%s to %s, %s, %d cables, both: %v, current: %v", a, b, how, cables, both, current)
}

func (w *wires) port() string { w.next++; return fmt.Sprint("p", w.next) }

// announced wires switches that announce themselves, for the most part.
func (w *wires) announced(ids []string) {
	r := w.r
	w.in = mapSwitches(ids...)
	if w.away = r.IntN(3) == 0; w.away {
		w.in.devices[0].site.Id = "lab"
	}
	off := map[string]bool{}
	for i := range w.in.devices {
		off[ids[i]] = r.IntN(4) == 0
		w.in.devices[i].stale = off[ids[i]]
	}
	protocol := func() string { return pick(r, []string{"lldp", "cdp"}) }
	unsure := map[string]bool{} // pairs in which somebody doesn't know a port
	pairs := map[string]bool{}
	for range r.IntN(8) {
		x, y := pick(r, ids), pick(r, ids)
		if x == y {
			continue
		}
		cables, lagA, lagB := 1, "", ""
		if r.IntN(3) == 0 {
			cables, lagA, lagB = 1+r.IntN(3), "lag"+w.port(), "po"+w.port()
		}
		pair := min(x, y) + max(x, y)
		saysA, saysB := r.IntN(4) > 0, r.IntN(4) > 0
		knowsA, knowsB := true, true
		if !pairs[pair] && r.IntN(3) == 0 {
			knowsA, knowsB = r.IntN(2) == 0, r.IntN(2) == 0
			unsure[pair] = !knowsA || !knowsB
		} else if unsure[pair] {
			continue // with several, nobody can tell which is which
		}
		pairs[pair] = true
		was := r.IntN(6) == 0 // both have stopped hearing each other
		endA, endB := "", ""
		for range cables {
			pa, pb := w.port(), w.port()
			w.in.ports = append(w.in.ports, mapPort{device: x, name: pa, lag: lagA}, mapPort{device: y, name: pb, lag: lagB})
			endA, endB = or(lagA, pa), or(lagB, pb)
			if saysA {
				w.in.hears(x, pa, protocol(), y, ifKnown(pb, knowsA), !was)
			}
			if saysB {
				w.in.hears(y, pb, protocol(), x, ifKnown(pa, knowsB), !was)
			}
		}
		if !saysA && !saysB {
			continue
		}
		if !saysB && !knowsA {
			endB = "?"
		}
		if !saysA && !knowsB {
			endA = "?"
		}
		// Who's off is only right as long as the other one doesn't know better.
		countsA, countsB := saysA && !was && (!off[x] || off[y] || saysB), saysB && !was && (!off[y] || off[x] || saysA)
		both := countsA && countsB
		if !countsA && !countsB {
			both = saysA && saysB
		}
		w.want[describe("d-"+x+" "+endA, "d-"+y+" "+endB, "announced", cables, both, countsA || countsB)] = true
	}
	// Somebody that nobody polls, whose port had another name before.
	for i := range r.IntN(4) {
		x, at, here := pick(r, ids), w.port(), r.IntN(4) > 0
		if w.away && x == "a" {
			continue // that's on the other site's map
		}
		mac := fmt.Sprintf("00:00:5e:00:53:%02x", i)
		t := w.in.stranger(x, at, "lldp", mac, "eth0", "x", "bridge")
		t.current, t.lastSeen = here, mapTime.Add(-time.Minute)
		name := "eth0"
		if r.IntN(2) == 0 {
			t = w.in.stranger(x, at, pick(r, []string{"lldp", "cdp"}), mac, "Port 1", "x", "bridge")
			t.current, t.lastSeen = false, mapTime.Add(time.Duration(r.IntN(3)-1)*time.Hour)
			if !here && t.lastSeen.After(mapTime.Add(-time.Minute)) {
				name = "Port 1"
			}
		}
		w.want[describe("d-"+x+" "+at, w.nodeOf(t)+" "+name, "announced", 1, false, here)] = true
	}
}

func ifKnown(port string, known bool) string {
	if known {
		return port
	}
	return ""
}

// nodeOf returns the node of somebody that nobody polls.
func (w *wires) nodeOf(t *mapTalker) string {
	alone := mapSwitches(t.device)
	alone.talkers = []mapTalker{*t}
	for _, n := range drawMap(alone).GetNodes() {
		if !n.GetPolled() {
			return n.GetNodeId()
		}
	}
	return ""
}

// silent adds a tree of switches that announce nothing.
func (w *wires) silent() {
	t := newTree(w.r)
	w.in.devices = append(w.in.devices, t.in.devices...)
	w.in.carries = append(w.in.carries, t.in.carries...)
	for i := range t.port {
		for o := range i {
			if t.neighbors(i, o) {
				w.want[describe("d-"+t.id(i)+" "+t.way(i, o), "d-"+t.id(o)+" "+t.way(o, i), forwarding, 1, false, true)] = true
			}
		}
	}
}

// tree is a network of switches that announce nothing. Some of them aren't polled, so nobody knows that
// they're there. Only what the forwarding tables have tells how the others are wired.
type tree struct {
	in     *mapInput
	polled []bool
	port   []map[int]string // of each switch, to those that it's wired to
}

func (*tree) id(i int) string { return fmt.Sprint("s", i) }

func newTree(r *rand.Rand) *tree {
	n := r.IntN(13)
	t := &tree{in: mapSwitches(), polled: make([]bool, n), port: make([]map[int]string, n)}
	silent := r.IntN(4) // how many of four aren't polled
	deep := r.IntN(3) > 0
	ports := 0
	for i := range n {
		t.port[i] = map[int]string{}
		if t.polled[i] = r.IntN(4) >= silent; t.polled[i] {
			t.in.devices = append(t.in.devices, mapSwitches(t.id(i)).devices...)
		}
		if i > 0 {
			o := r.IntN(i)
			if deep {
				o = max(o, i-1-r.IntN(3)) // most hang off one of the last ones, so this gets long
			}
			ports += 2
			t.port[i][o], t.port[o][i] = fmt.Sprint("t", ports-1), fmt.Sprint("t", ports)
		}
	}
	for i := range n {
		for o := range n {
			if i != o && t.polled[i] && t.polled[o] {
				t.in.carry(t.id(i), t.way(i, o), t.id(o))
			}
		}
	}
	return t
}

// path is the way from one switch to another, with both of them.
func (t *tree) path(from, to int) []int {
	var walk func(at, before int) []int
	walk = func(at, before int) []int {
		if at == to {
			return []int{at}
		}
		for next := range t.port[at] {
			if next != before {
				if rest := walk(next, at); rest != nil {
					return append([]int{at}, rest...)
				}
			}
		}
		return nil
	}
	return walk(from, -1)
}

// way is the port of one that leads to another.
func (t *tree) way(from, to int) string { return t.port[from][t.path(from, to)[1]] }

// among are the polled ones between two others, and those that hang off the way from one to the other.
func (t *tree) among(a, b int) (between, off []int) {
	path := t.path(a, b)
	for z := range t.port {
		switch {
		case z == a || z == b || !t.polled[z]:
		case slices.Contains(path, z):
			between = append(between, z)
		case !slices.Contains(t.path(z, b), a) && !slices.Contains(t.path(z, a), b):
			off = append(off, z)
		}
	}
	return between, off
}

// neighbors reports whether no polled one is between two others, or hangs off the way.
func (t *tree) neighbors(a, b int) bool {
	if !t.polled[a] || !t.polled[b] {
		return false
	}
	between, off := t.among(a, b)
	return len(between)+len(off) == 0
}

// However deep the tree is, whoever isn't polled, and whatever has dropped out of the tables: whoever are
// neighbors and have each other are linked, on the right ports. Others are only linked if what's left of
// the tables can't tell that somebody is between them, or hangs off the way.
func TestPropertyMapForwarding(t *testing.T) {
	t.Parallel()
	property(t, 1000, func(t *testing.T, r *rand.Rand) {
		tr := newTree(r)
		if lost := r.IntN(4); lost > 0 {
			tr.in.carries = slices.DeleteFunc(tr.in.carries, func(mapCarry) bool { return r.IntN(10) < lost })
		}
		r.Shuffle(len(tr.in.carries), func(a, b int) { tr.in.carries[a], tr.in.carries[b] = tr.in.carries[b], tr.in.carries[a] })
		has := func(a, b int) bool {
			return slices.ContainsFunc(tr.in.carries, func(c mapCarry) bool { return c.device == tr.id(a) && c.other == tr.id(b) })
		}
		alone := func(a, b int) bool { // b is the only one that a has on its port
			n := 0
			for _, c := range tr.in.carries {
				if c.device == tr.id(a) && c.port == tr.way(a, b) {
					n++
				}
			}
			return n == 1
		}
		got := map[string]bool{}
		for _, l := range drawMap(tr.in).GetLinks() {
			a, b := l.GetA(), l.GetB()
			if a.GetNodeId() > b.GetNodeId() {
				a, b = b, a
			}
			key := fmt.Sprintf("%s %s %s %s", a.GetNodeId(), or(a.GetPort(), "?"), b.GetNodeId(), or(b.GetPort(), "?"))
			if got[key] {
				t.Errorf("%s is there twice", key)
			}
			got[key] = true
		}
		for a := range tr.port {
			for b := range tr.port {
				if !tr.polled[a] || !tr.polled[b] || tr.id(a) >= tr.id(b) || !has(a, b) && !has(b, a) {
					continue
				}
				end := func(x, y int) string {
					if has(x, y) {
						return "d-" + tr.id(x) + " " + tr.way(x, y)
					}
					return "d-" + tr.id(x) + " ?"
				}
				key := end(a, b) + " " + end(b, a)
				drawn := got[key]
				delete(got, key)
				between, off := tr.among(a, b)
				if len(between)+len(off) == 0 {
					if !drawn && (has(a, b) && has(b, a) || has(a, b) && alone(a, b) || has(b, a) && alone(b, a)) {
						t.Errorf("%s is missing", key)
					}
					continue
				}
				for _, z := range between {
					if drawn && has(z, a) && has(z, b) {
						t.Errorf("there's %s, but %s has them on different ports", key, tr.id(z))
					}
				}
				for _, z := range append(between, off...) {
					if drawn && has(a, z) && has(b, z) {
						t.Errorf("there's %s, but %s is behind both ports", key, tr.id(z))
					}
				}
			}
		}
		for key := range got {
			t.Errorf("there's no such link as %s", key)
		}
	})
}
