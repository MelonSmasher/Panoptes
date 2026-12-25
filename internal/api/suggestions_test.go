package api

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

var midday = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

func hardwareNo(s string) net.HardwareAddr {
	mac, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return mac
}

// heardBy is what a switch heard so many minutes after midday.
func heardBy(device, port, protocol string, minute int, change func(*neighbor)) neighbor {
	n := neighbor{
		by:   &apiv1.InfrastructureSuggestion_Sighting{Device: &apiv1.Named{Id: device, Name: strings.ToUpper(device)}, Port: port, Protocol: protocol},
		site: "hq", space: "lan", eye: "east", capabilities: []string{"bridge"}, lastSeen: midday.Add(time.Duration(minute) * time.Minute),
	}
	change(&n)
	return n
}

func TestSuggest(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr
	closet := hardwareNo("00:00:5e:00:53:01")
	heard := []neighbor{
		// One switch, heard twice over LLDP and once over CDP. Only its address links those.
		heardBy("core", "1/1", "lldp", 1, func(n *neighbor) {
			n.id, n.mac, n.name, n.says, n.addresses = closet.String(), closet, "closet", "A switch", []netip.Addr{ip("10.0.0.5"), ip("fd00::5")}
		}),
		heardBy("edge", "7", "lldp", 3, func(n *neighbor) { n.id, n.mac, n.space, n.site = closet.String(), closet, "lab", "annex" }),
		heardBy("core", "1/2", "cdp", 2, func(n *neighbor) {
			n.id, n.name, n.addresses, n.capabilities = "closet.example(ABC)", "closet.example", []netip.Addr{ip("10.0.0.5")}, []string{"bridge", "igmp"}
		}),
		heardBy("core", "1/1", "lldp", 0, func(n *neighbor) { n.id, n.mac = closet.String(), closet }), // on another of its ports
		// What isn't worth it.
		heardBy("core", "1/3", "lldp", 0, func(n *neighbor) { n.id, n.name, n.capabilities = "phone", "a phone", []string{"bridge", "telephone"} }),
		heardBy("core", "1/4", "lldp", 0, func(n *neighbor) { n.id, n.name, n.capabilities = "host", "a server", []string{"station"} }),
		heardBy("core", "1/5", "lldp", 0, func(n *neighbor) { n.id, n.name, n.capabilities = "mute", "it doesn't say", nil }),
		// What's read already, by its address, by a port's MAC, and because ingest knows.
		heardBy("core", "1/6", "cdp", 0, func(n *neighbor) { n.id, n.name, n.addresses = "edge", "edge", []netip.Addr{ip("10.0.0.2")} }),
		heardBy("core", "1/7", "lldp", 0, func(n *neighbor) { n.id, n.name, n.mac = "edge", "edge", hardwareNo("00:00:5e:00:53:22") }),
		heardBy("core", "1/8", "lldp", 0, func(n *neighbor) { n.id, n.name, n.polled = "edge", "edge", true }),
		// The same address in another address space is another device.
		heardBy("far", "1", "cdp", 0, func(n *neighbor) {
			n.id, n.name, n.space, n.addresses = "twin", "Twin", "lab", []netip.Addr{ip("10.0.0.2")}
		}),
		// Excluded, all of it or in part.
		heardBy("core", "1/9", "cdp", 0, func(n *neighbor) { n.id, n.name, n.addresses = "fragile", "fragile", []netip.Addr{ip("10.0.9.1")} }),
		heardBy("core", "1/10", "cdp", 0, func(n *neighbor) {
			n.id, n.name, n.addresses, n.capabilities = "router", "Border\nrouter", []netip.Addr{ip("10.0.9.2"), ip("10.0.0.9")}, []string{"router", "telephone"}
		}),
		// It says next to nothing.
		heardBy("core", "1/11", "lldp", 0, func(n *neighbor) {
			n.id, n.mac, n.capabilities = "00:00:5e:00:53:33", hardwareNo("00:00:5e:00:53:33"), []string{"wlan_access_point"}
		}),
	}
	lan := "lan"
	known := &knownDevices{
		addresses:  map[spaceAddress]bool{{"lan", ip("10.0.0.2")}: true},
		macs:       map[string]bool{"00:00:5e:00:53:22": true},
		exclusions: []leftAlone{{&lan, netip.MustParsePrefix("10.0.9.0/24")}},
	}
	settings := func(name, address, site, space string) *apiv1.InfrastructureSettings {
		return &apiv1.InfrastructureSettings{Name: name, Address: address, Port: 161, Profile: "auto", SiteId: site, AddressSpaceId: space, PollerEyeId: "east"}
	}
	by := func(device, port, protocol string) *apiv1.InfrastructureSuggestion_Sighting {
		return &apiv1.InfrastructureSuggestion_Sighting{Device: &apiv1.Named{Id: device, Name: strings.ToUpper(device)}, Port: port, Protocol: protocol}
	}
	at := func(minute int) *time.Time { v := midday.Add(time.Duration(minute) * time.Minute); return &v }
	want := []*apiv1.InfrastructureSuggestion{
		{
			Mac: "00:00:5e:00:53:33", Capabilities: []string{"wlan_access_point"}, Settings: settings("00:00:5e:00:53:33", "", "hq", "lan"),
			Heard: []*apiv1.InfrastructureSuggestion_Sighting{by("core", "1/11", "lldp")}, LastSeen: timestamp(at(0)),
		},
		{
			Name: "Border\nrouter", Capabilities: []string{"router", "telephone"}, Addresses: []string{"10.0.0.9"}, Settings: settings("Border router", "10.0.0.9", "hq", "lan"),
			Heard: []*apiv1.InfrastructureSuggestion_Sighting{by("core", "1/10", "cdp")}, LastSeen: timestamp(at(0)),
		},
		{
			Name: "closet.example", Description: "A switch", Mac: closet.String(), Capabilities: []string{"bridge", "igmp"}, Addresses: []string{"10.0.0.5", "fd00::5"},
			// It was heard last in the annex, but it didn't give an address there. What's at 10.0.0.5 in the
			// lab is somebody else.
			Settings: settings("closet.example", "10.0.0.5", "hq", "lan"),
			Heard:    []*apiv1.InfrastructureSuggestion_Sighting{by("edge", "7", "lldp"), by("core", "1/2", "cdp"), by("core", "1/1", "lldp")}, LastSeen: timestamp(at(3)),
		},
		{
			Name: "Twin", Capabilities: []string{"bridge"}, Addresses: []string{"10.0.0.2"}, Settings: settings("Twin", "10.0.0.2", "hq", "lab"),
			Heard: []*apiv1.InfrastructureSuggestion_Sighting{by("far", "1", "cdp")}, LastSeen: timestamp(at(0)),
		},
	}
	// The order that they come in doesn't matter.
	for turn := range len(heard) {
		var got []*apiv1.InfrastructureSuggestion
		ids := map[string]bool{}
		for _, f := range suggest(slices.Concat(heard[turn:], heard[:turn]), known) {
			ids[f.GetSuggestionId()] = true
			f.SuggestionId = ""
			got = append(got, f.InfrastructureSuggestion)
		}
		if len(ids) != len(want) || ids[""] {
			t.Errorf("the IDs are %v, want %d different ones", ids, len(want))
		}
		if !slices.EqualFunc(got, want, func(a, b *apiv1.InfrastructureSuggestion) bool { return proto.Equal(a, b) }) {
			t.Fatalf("starting with number %d, the suggestions are\n%v\nwant\n%v", turn, got, want)
		}
	}
}

// Several eyes and switches can hear a device, and each in its own address space. An address, the address
// space and the eye that would read it only make sense together, because its password goes there.
func TestSuggestedPlace(t *testing.T) {
	t.Parallel()
	closet := hardwareNo("00:00:5e:00:53:01")
	type sighting struct {
		minute           int
		space, eye, site string
		addresses        string
	}
	lan, lab := "lan", "lab"
	known := &knownDevices{exclusions: []leftAlone{{&lab, netip.MustParsePrefix("10.9.0.0/16")}, {&lan, netip.MustParsePrefix("10.8.0.0/16")}}}
	for what, tt := range map[string]struct {
		heard []sighting
		want  string // address, address space, eye and site
	}{
		"the newest one has the higher address":          {[]sighting{{1, "lan", "east", "hq", "10.0.0.5"}, {2, "lab", "west", "annex", "10.7.0.5"}}, "10.7.0.5 lab west annex"},
		"the newest one has the lower address":           {[]sighting{{1, "lan", "east", "hq", "10.7.0.5"}, {2, "lab", "west", "annex", "10.0.0.5"}}, "10.0.0.5 lab west annex"},
		"the same address in both":                       {[]sighting{{2, "lan", "east", "hq", "10.0.0.5"}, {1, "lab", "west", "annex", "10.0.0.5"}}, "10.0.0.5 lan east hq"},
		"the newest one has none":                        {[]sighting{{1, "lan", "east", "hq", "10.0.0.5"}, {2, "lab", "west", "annex", ""}}, "10.0.0.5 lan east hq"},
		"the newest one's is excluded":                   {[]sighting{{1, "lan", "east", "hq", "10.0.0.5"}, {2, "lab", "west", "annex", "10.9.0.5"}}, "10.0.0.5 lan east hq"},
		"what's excluded elsewhere isn't here":           {[]sighting{{1, "lan", "east", "hq", "10.0.0.5"}, {2, "lab", "west", "annex", "10.8.0.5"}}, "10.8.0.5 lab west annex"},
		"nobody has one":                                 {[]sighting{{1, "lan", "east", "hq", ""}, {2, "lab", "west", "annex", ""}}, " lab west annex"},
		"IPv4 from the same place comes first":           {[]sighting{{1, "lan", "east", "hq", "10.0.0.5"}, {2, "lan", "east", "hq", "fd00::5"}}, "10.0.0.5 lan east hq"},
		"another eye in the same space":                  {[]sighting{{1, "lan", "east", "hq", "10.0.0.5"}, {2, "lan", "west", "hq", "10.0.1.5"}}, "10.0.1.5 lan west hq"},
		"the same eye in two address spaces":             {[]sighting{{1, "lan", "east", "hq", "10.0.0.5"}, {2, "lab", "east", "hq", "10.7.0.5"}}, "10.7.0.5 lab east hq"},
		"two addresses there, and a lower one elsewhere": {[]sighting{{1, "lan", "east", "hq", "10.0.0.1"}, {2, "lab", "west", "annex", "10.7.0.9 10.7.0.5"}}, "10.7.0.5 lab west annex"},
	} {
		var heard []neighbor
		for i, s := range tt.heard {
			heard = append(heard, heardBy("switch", "1/"+strings.Repeat("1", i+1), "lldp", s.minute, func(n *neighbor) {
				n.id, n.name, n.mac, n.space, n.eye, n.site = closet.String(), "closet", closet, s.space, s.eye, s.site
				for _, a := range strings.Fields(s.addresses) {
					n.addresses = append(n.addresses, netip.MustParseAddr(a))
				}
			}))
		}
		for range len(heard) {
			heard = append(heard[1:], heard[0])
			list := suggest(heard, known)
			if len(list) != 1 {
				t.Errorf("%s: there are %d suggestions", what, len(list))
				continue
			}
			set := list[0].GetSettings()
			if got := strings.Join([]string{set.GetAddress(), set.GetAddressSpaceId(), set.GetPollerEyeId(), set.GetSiteId()}, " "); got != tt.want {
				t.Errorf("%s: %q, want %q", what, got, tt.want)
			}
		}
	}
}

// An eye hears LLDP and CDP below its VLAN interfaces, so without a range that has the address, it's unclear
// where that is. Then it takes the name as well to say that a device is read already.
func TestUnclearPlace(t *testing.T) {
	t.Parallel()
	at := netip.MustParseAddr("10.1.0.7")
	known := &knownDevices{
		addresses: map[spaceAddress]bool{{"lan", at}: true},
		called:    map[calledAt]bool{calledIn("Basement", at): true, calledIn("192.0.2.1", at): true},
		ranges:    []planRange{{eye: "east", space: "lab", cidr: netip.MustParsePrefix("10.7.0.0/24")}},
	}
	for name, want := range map[string]string{
		"basement": "read already", "BASEMENT.example(ABC123)": "read already", "Basement (ABC123)": "read already", "192.0.2.1": "read already",
		"Loft": "", "192.0.2.2": "", "": "", ".": "", "(": "", "..example": "",
	} {
		heard := func(ip netip.Addr) []neighbor {
			return []neighbor{heardBy("", "eno2", "cdp", 0, func(n *neighbor) {
				n.by.Device, n.by.Eye = nil, &apiv1.Named{Id: "east", Name: "East"}
				n.id, n.name, n.unclear, n.addresses = "x", name, true, []netip.Addr{ip}
			})}
		}
		got := "read already"
		if list := suggest(heard(at), known); len(list) > 0 {
			got = list[0].GetSettings().GetAddress() + list[0].GetSettings().GetAddressSpaceId()
		}
		if got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
		// The eye has a range with this one.
		list := suggest(heard(netip.MustParseAddr("10.7.0.7")), known)
		if len(list) != 1 || list[0].GetSettings().GetAddress() != "10.7.0.7" || list[0].GetSettings().GetAddressSpaceId() != "lab" {
			t.Errorf("%q in a range of the eye: %v", name, list)
		}
	}
}

func TestDismissals(t *testing.T) {
	t.Parallel()
	mac1, mac2 := "mac 00:00:5e:00:53:01", "mac 00:00:5e:00:53:02"
	at1, at2 := "address lan 10.0.0.1", "address lan 10.0.0.2"
	for what, tt := range map[string]struct {
		dismissed, now []string
		want           bool
	}{
		"the same":                            {[]string{mac1, at1}, []string{mac1, at1}, true},
		"it has another address now":          {[]string{mac1, at1}, []string{mac1, at2}, true},
		"another switch at the same address":  {[]string{mac1, at1}, []string{mac2, at1}, false},
		"its MAC address is known now":        {[]string{at1}, []string{mac1, at1}, true},
		"only its address is known now":       {[]string{mac1, at1}, []string{at1, at2}, true},
		"the same address in another network": {[]string{at1}, []string{"address lab 10.0.0.1"}, false},
		"one of its ports' addresses":         {[]string{mac1, mac2}, []string{mac2, at2}, true},
		"a name, which is all that it has":    {[]string{"name lan x closet"}, []string{"name lan x closet"}, true},
		"somebody else":                       {[]string{mac1, at1}, []string{mac2, at2}, false},
	} {
		if got := (&dismissal{keys: tt.dismissed}).is(tt.now); got != tt.want {
			t.Errorf("%s: %v, want %v", what, got, tt.want)
		}
	}
}

func TestTidyName(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"core-1": "core-1", " a \t b\n": "a b", "": "", "\x01": "", strings.Repeat("é", 150): strings.Repeat("é", 100), strings.Repeat("x", 99) + " yz": strings.Repeat("x", 99),
	} {
		if got := tidyName(in); got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
	}
}
