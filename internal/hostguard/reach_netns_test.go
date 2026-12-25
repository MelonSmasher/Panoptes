//go:build netns

package hostguard

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// The kernel's routes, as they are on a host with VLANs: in several tables, with a default route, and through more
// than one router.
func TestNetnsRoutes(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{
		"link add eno1 type dummy", "link add vlan10 type dummy", "link add vlan20 type dummy",
		"addr add 192.0.2.10/24 dev eno1", "addr add 10.0.10.2/24 dev vlan10", "addr add 2001:db8:10::2/64 dev vlan10 nodad", "addr add 10.0.20.2/24 dev vlan20",
		"link set eno1 up", "link set vlan10 up", "link set vlan20 up",
		"route add default via 192.0.2.1", "route add 10.10.0.0/16 via 10.0.10.1", "route add 10.20.0.0/16 via 10.0.20.1 table 100",
		"route add 10.30.0.0/16 nexthop via 10.0.10.1 nexthop via 10.0.20.1", "route add blackhole 10.40.0.0/16",
	} {
		netnstest.Run(t, ip, strings.Fields(args)...)
	}
	routes, err := readRoutes()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range routes {
		got = append(got, fmt.Sprintf("%s %s %v", r.to, r.iface, r.connected))
	}
	slices.Sort(got)
	want := []string{
		"0.0.0.0/0 eno1 false", "10.0.10.0/24 vlan10 true", "10.0.20.0/24 vlan20 true", "10.10.0.0/16 vlan10 false", "10.20.0.0/16 vlan20 false",
		"10.30.0.0/16 vlan10 false", "10.30.0.0/16 vlan20 false", "192.0.2.0/24 eno1 true", "2001:db8:10::/64 vlan10 true",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the routes are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
