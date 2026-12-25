//go:build netns

package hostguard

import (
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// Real kernel interfaces, routes, policy rules and neighbor table: down VLANs, container bridges,
// proxy ARP routes/neighbors, and policy routing must never be reported as directly attached.
func TestNetnsConnectedNetworks(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	host := netnstest.Current(t)
	peer := netnstest.New(t)
	downPeer := netnstest.New(t)
	router := netnstest.New(t)

	// eno1 connected to a real router; vlan10 up with carrier; vlan20 admin down; vlan30 no carrier.
	netnstest.Join(t, host, "eno1", router, "lan0")
	netnstest.Join(t, host, "vlan10", peer, "eth0")
	netnstest.Join(t, host, "vlan30", downPeer, "eth0")
	downPeer.Run(t, ip, "link", "set", "eth0", "down")

	for _, args := range []string{
		"link add vlan20 type dummy",
		"link add docker0 type bridge",
		"link add panoptes-worker type bridge",
		"addr add 192.0.2.10/24 dev eno1",
		"addr add 198.51.100.10/24 dev vlan10",
		"addr add 2001:db8:10::10/64 dev vlan10 nodad",
		"addr add 203.0.113.10/24 dev vlan20",
		"addr add 198.18.1.10/24 dev vlan30",
		"addr add 172.17.0.1/16 dev docker0",
		"addr add 198.19.212.1/24 dev panoptes-worker",
		"link set eno1 up",
		"link set vlan10 up",
		"link set vlan30 up",
		"link set docker0 up",
		"link set panoptes-worker up",
		"route add default via 192.0.2.1",
		// Proxy ARP style interface route without a gateway.
		"route add 198.18.50.0/24 dev eno1",
	} {
		host.Run(t, ip, strings.Fields(args)...)
	}
	router.AddAddr(t, "lan0", "192.0.2.1/24")
	peer.AddAddr(t, "eth0", "198.51.100.20/24")

	eventually(t, "eno1 and vlan10 are up", func() bool {
		return strings.Contains(host.Run(t, ip, "-o", "link", "show", "eno1"), "state UP") &&
			strings.Contains(host.Run(t, ip, "-o", "link", "show", "vlan10"), "state UP")
	})

	vlans := []string{"vlan10", "vlan20", "vlan30"}
	mgmt := []string{"eno1"}
	read := func() string {
		t.Helper()
		snap, err := readHostNetwork()
		if err != nil {
			t.Fatal(err)
		}
		return formatNetworks(connected(vlans, mgmt, "panoptes-worker", snap))
	}

	want := "192.0.2.0/24 eno1, 198.51.100.0/24 vlan10, 2001:db8:10::/64 vlan10"
	if got := read(); got != want {
		t.Fatalf("baseline: got %q, want %q", got, want)
	}

	// Policy routing redirecting worker traffic to table 100 with a default route disqualifies IPv4.
	host.Run(t, ip, "route", "add", "default", "via", "192.0.2.1", "table", "100")
	host.Run(t, ip, "rule", "add", "pref", "100", "from", "198.19.212.0/24", "lookup", "100")
	if got := read(); got != "2001:db8:10::/64 vlan10" {
		t.Errorf("with policy routing default route: got %q, want only IPv6", got)
	}
	host.Run(t, ip, "rule", "del", "pref", "100")

	// Policy routing targeting only vlan10 leaves eno1 near.
	host.Run(t, ip, "rule", "add", "pref", "101", "to", "198.51.100.0/24", "lookup", "100")
	if got := read(); got != "192.0.2.0/24 eno1, 2001:db8:10::/64 vlan10" {
		t.Errorf("with policy routing for vlan10: got %q", got)
	}
	host.Run(t, ip, "rule", "del", "pref", "101")
	host.Run(t, ip, "route", "del", "default", "table", "100")

	// Proxy ARP in the neighbor table: router's MAC answers for another IP in 192.0.2.0/24.
	var routerMAC string
	router.Do(t, func() {
		out := router.Run(t, ip, "-o", "link", "show", "lan0")
		if _, rest, ok := strings.Cut(out, "link/ether "); ok {
			routerMAC, _, _ = strings.Cut(rest, " ")
		}
	})
	if routerMAC == "" {
		t.Fatal("could not read router lan0 MAC")
	}
	host.Run(t, ip, "neigh", "replace", "192.0.2.1", "lladdr", routerMAC, "dev", "eno1", "nud", "reachable")
	host.Run(t, ip, "neigh", "replace", "192.0.2.150", "lladdr", routerMAC, "dev", "eno1", "nud", "stale")
	if got := read(); got != "198.51.100.0/24 vlan10, 2001:db8:10::/64 vlan10" {
		t.Errorf("with proxy ARP neighbor on eno1: got %q", got)
	}
	host.Run(t, ip, "neigh", "del", "192.0.2.150", "dev", "eno1")

	// Guard writes connected networks into status.json. The real interfaces are for management here: it changes the settings
	// of the others, and /proc/sys is read-only in the test containers. See testTable.
	g := &Guard{Table: testTable, VLANs: []string{"test10"}, Management: append(mgmt, "vlan10"), WorkerBridge: "panoptes-worker"}
	startGuard(t, g)
	s, err := status.Read(g.StatusDir)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus := []status.Network{
		{Network: netip.MustParsePrefix("192.0.2.0/24"), Interface: "eno1"},
		{Network: netip.MustParsePrefix("198.51.100.0/24"), Interface: "vlan10"},
		{Network: netip.MustParsePrefix("2001:db8:10::/64"), Interface: "vlan10"},
	}
	if !slices.Equal(s.Connected, wantStatus) {
		t.Errorf("guard status Connected = %v, want %v", s.Connected, wantStatus)
	}
}
