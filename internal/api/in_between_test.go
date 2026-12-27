package api

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Two sites hear the same switch, and nobody reads it. Each one's map has it once, with the other site's core behind it.
func TestMapSwitchInBetween(t *testing.T) {
	t.Parallel()
	const far, name = "00:00:5e:00:53:71", "SW_FAR_01.far.example"
	south := &apiv1.Named{Id: "south", Name: "South"}
	sites := func(more func(in *mapInput)) *mapInput {
		in := mapSwitches("a", "b")
		in.devices[1].site = south
		in.stranger("a", "1:1", "lldp", far, "Te1/0/5", name, "bridge", "router")
		more(in)
		return in
	}
	// The other core says the name without the domain, over another protocol.
	both := func(in *mapInput) { in.stranger("b", "1:22", "cdp", far, "Te2/0/14", "sw_far_01", "bridge", "router") }
	const north = "d-a 1:1 - u Te1/0/5 lldp x1"
	for _, tt := range []struct {
		what string
		make func(in *mapInput)
		want string
	}{
		{"both hear it", both, north + "; d-b 1:22 - u Te2/0/14 cdp x1"},
		{"only this one does", func(*mapInput) {}, north},
		{"the other one doesn't any more", func(in *mapInput) { both(in); in.talkers[1].current = false }, north},
		{"the MAC address is the same, and the name isn't", func(in *mapInput) { both(in); in.talkers[1].name = "SW_FAR_02" }, north},
		{"the name is the same, and the MAC address isn't", func(in *mapInput) { both(in); in.talkers[1].mac[5]++ }, north},
		{"it has no name", func(in *mapInput) { both(in); in.talkers[0].name, in.talkers[1].name = "", "" }, north},
		{"it's named as it came", func(in *mapInput) { both(in); in.talkers[0].name, in.talkers[1].name = "Switch", "switch" }, north},
		{"it's named as anything could be", func(in *mapInput) {
			both(in)
			in.talkers[0].name, in.talkers[1].name = "localhost", "localhost.example"
		}, north},
		{"a desk phone that only says that it bridges", func(in *mapInput) { both(in); in.talkers[0].medClass, in.talkers[1].medClass = 3, 3 }, north},
		{"it's an access point", func(in *mapInput) {
			both(in)
			in.talkers[0].capabilities, in.talkers[1].capabilities = []string{"bridge", "wlan_access_point"}, []string{"bridge", "wlan_access_point"}
		}, north},
		{"the other one also hears somebody else", func(in *mapInput) {
			both(in)
			in.stranger("b", "1:23", "lldp", "00:00:5e:00:53:72", "7", "sw-south-lab", "bridge")
		}, north + "; d-b 1:22 - u Te2/0/14 cdp x1"},
	} {
		in := sites(tt.make)
		got := drawMap(in)
		if s := drawn(got); s != tt.want {
			t.Errorf("%s:\ngot  %s\nwant %s", tt.what, s, tt.want)
		}
		strangers := 0
		for _, n := range got.GetNodes() {
			switch {
			case strings.HasPrefix(n.GetNodeId(), "u-"):
				strangers++
				if n.GetOtherSite() != nil || n.GetPolled() {
					t.Errorf("%s: it's %v", tt.what, n)
				}
			case n.GetNodeId() == "d-b" && n.GetOtherSite().GetId() != "south":
				t.Errorf("%s: the other core is %v", tt.what, n)
			}
		}
		if strangers != 1 {
			t.Errorf("%s: there are %d of it", tt.what, strangers)
		}
	}

	in := sites(both)
	in.site = south
	if s := drawn(drawMap(in)); s != "d-b 1:22 - u Te2/0/14 cdp x1; "+north {
		t.Errorf("from the other site, it's %s", s)
	}
	// It can be in the inventory of one site only.
	in = sites(both)
	in.talkers[1].space = "south"
	in.inventory = map[mapMAC]*apiv1.Named{{"south", far}: {Id: "far-dev", Name: "far"}}
	for _, n := range drawMap(in).GetNodes() {
		if strings.HasPrefix(n.GetNodeId(), "u-") && n.GetDevice().GetId() != "far-dev" {
			t.Errorf("its device is %v", n.GetDevice())
		}
	}
	// A MAC address that isn't one machine's alone says nothing: none, everybody's, a group's, one that somebody made up, and those that routers share.
	for _, mac := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:80:c2:00:00:0e", "02:00:5e:00:53:71", "00:00:5e:00:01:07", "00:00:0c:07:ac:07", "00:00:0c:9f:f0:07", "00:07:b4:00:07:01"} {
		in := sites(both)
		in.talkers[0].mac, _ = net.ParseMAC(mac)
		in.talkers[1].mac = in.talkers[0].mac
		if s := drawn(drawMap(in)); s != north {
			t.Errorf("with %s, it's %s", mac, s)
		}
	}
	// It's the same node for a pull, which goes by what one site hears. And what the other site says of its addresses doesn't make two strangers here one.
	in = sites(func(*mapInput) {})
	in.talkers[0].addresses = []netip.Addr{netip.MustParseAddr("192.0.2.77")}
	in.stranger("a", "1:2", "lldp", "00:00:5e:00:53:75", "3", "sw-lab", "bridge").addresses = []netip.Addr{netip.MustParseAddr("192.0.2.78")}
	alone := wireMap(in).nodes
	both(in)
	in.talkers[2].addresses = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.78")}
	joined := wireMap(in).nodes
	if len(joined) != len(alone)+1 {
		t.Errorf("there are %d nodes, and %d without the other site", len(joined), len(alone))
	}
	for id := range alone {
		if joined[id] == nil {
			t.Errorf("%s isn't there any more", id)
		}
	}

	// It announces another address at each end, and each is a device by itself in the inventory.
	in = sites(both)
	in.talkers[0].known, in.talkers[1].known = &apiv1.Named{Id: "one"}, &apiv1.Named{Id: "other"}
	for site, want := range map[*apiv1.Named]string{in.site: "one", south: "other"} {
		in.site = site
		for _, n := range drawMap(in).GetNodes() {
			if strings.HasPrefix(n.GetNodeId(), "u-") && n.GetDevice().GetId() != want {
				t.Errorf("at %s, its device is %v", site.GetId(), n.GetDevice())
			}
		}
	}

	// The building in between has a site of its own by now, whose switches hear it too.
	in = sites(both)
	middle := &apiv1.Named{Id: "middle", Name: "Middle"}
	in.devices = append(in.devices, mapDevice{id: "c", name: "Switch c", lastSeen: &mapTime, switching: true, site: middle})
	in.stranger("c", "48", "lldp", far, "Te1/0/1", name, "bridge", "router")
	in.site = middle
	if s := drawn(drawMap(in)); s != "d-c 48 - u Te1/0/1 lldp x1; d-a 1:1 - u Te1/0/5 lldp x1; d-b 1:22 - u Te2/0/14 cdp x1" {
		t.Errorf("from the building in between, it's %s", s)
	}
	// And somebody reads it.
	in = sites(both)
	in.talkers[0].remote, in.talkers[1].remote, in.talkers[0].remotePort, in.talkers[1].remotePort = "m", "m", "Te1/0/5", "Te2/0/14"
	in.devices = append(in.devices, mapDevice{id: "m", name: "far", lastSeen: &mapTime, switching: true, site: middle})
	in.site = middle
	got := drawMap(in)
	if s := drawn(got); s != "d-m Te1/0/5 - d-a 1:1 lldp x1; d-m Te2/0/14 - d-b 1:22 cdp x1" || len(got.GetNodes()) != 3 {
		t.Errorf("once it's read, it's %s, with %d nodes", s, len(got.GetNodes()))
	}
}
