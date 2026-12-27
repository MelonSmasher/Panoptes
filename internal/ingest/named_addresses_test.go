package ingest

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

func TestAddressesInTheNamesOfInterfaces(t *testing.T) {
	t.Parallel()
	exos := systemRow{ObjectID: "1.3.6.1.4.1.1916.2.999", Description: "ExtremeXOS (X000-24t) version 30.9.8.7"}
	names := func(system systemRow, names ...string) (found []string) {
		ports := &topology.Ports{}
		for i, n := range names {
			ports.List = append(ports.List, topology.Port{Name: n, IfIndex: uint32(1000001 + i)}) //nolint:gosec // a few
		}
		for _, a := range namedAddresses(system, ports) {
			address := netip.PrefixFrom(a.ip, int(a.length)).String()
			if of := names[a.index-1000001]; !strings.Contains(of, address) {
				t.Errorf("%s is on the interface %q", address, of)
			}
			found = append(found, address)
		}
		return found
	}
	for name, want := range map[string]string{
		"xlink rtif(198.51.100.18/29)":       "198.51.100.18/29",
		"rtif(192.0.2.8/18)":                 "192.0.2.8/18",
		"two words rtif(192.0.2.1/24)":       "192.0.2.1/24",
		"point rtif(192.0.2.0/31)":           "192.0.2.0/31",
		"loop rtif(192.0.2.255/32)":          "192.0.2.255/32",
		"xlink":                              "",
		"xlink rtif(198.51.100.18/29) old":   "",
		"xlinkrtif(198.51.100.18/29)":        "",
		"xlink RTIF(198.51.100.18/29)":       "",
		"xlink rtif(198.51.100.18)":          "",
		"xlink rtif( 198.51.100.18/29 )":     "",
		"xlink rtif(198.51.100.18/33)":       "",
		"xlink rtif(198.51.100.18/0)":        "",
		"xlink rtif(198.51.100.018/29)":      "",
		"xlink rtif(198.51.100/29)":          "",
		"xlink rtif(198.51.100.300/29)":      "",
		"xlink rtif(2001:db8::1/64)":         "",
		"xlink rtif(198.51.100.16/29)":       "", // the network itself
		"xlink rtif(198.51.100.23/29)":       "", // everybody in it
		"xlink rtif(0.0.0.0/8)":              "",
		"xlink rtif(127.0.0.1/8)":            "",
		"xlink rtif(224.0.0.5/24)":           "",
		"xlink rtif(255.255.255.255/32)":     "",
		"xlink rtif(198.51.100.18/29) ":      "",
		"see rtif(192.0.2.1/24) and nothing": "",
	} {
		var all []string
		if want != "" {
			all = []string{want}
		}
		if got := names(exos, name); !slices.Equal(got, all) {
			t.Errorf("%q has %v, want %v", name, got, all)
		}
	}
	// In two virtual routers, an address can be there twice. The names don't say which is which.
	if got := names(exos, "b rtif(192.0.2.9/24)", "a rtif(192.0.2.1/24)", "c rtif(192.0.2.9/24)"); !slices.Equal(got, []string{"192.0.2.1/24"}) {
		t.Errorf("with one address twice, there's %v", got)
	}
	// Anybody else can call an interface what they like.
	for _, other := range []systemRow{
		{ObjectID: "1.3.6.1.4.1.8072.3.2.10", Description: "ExtremeXOS (X000-24t) version 30.9.8.7"},
		{ObjectID: "1.3.6.1.4.1.19160.1", Description: "ExtremeXOS (X000-24t) version 30.9.8.7"},
		{ObjectID: "1.3.6.1.4.1.1916.2.999", Description: "Example access point"},
		{Description: "ExtremeXOS"}, {},
	} {
		if got := names(other, "xlink rtif(198.51.100.18/29)"); got != nil {
			t.Errorf("%+v has %v by its names", other, got)
		}
	}
	if got := namedAddresses(systemRow{ObjectID: "1.3.6.1.4.1.1916.2.999", Description: "Switch Engine (X000-24t)"}, nil); got != nil {
		t.Errorf("without interfaces, there's %v", got)
	}
}
