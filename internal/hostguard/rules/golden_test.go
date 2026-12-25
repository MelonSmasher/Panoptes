package rules_test

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func addr(s string) netip.Addr         { return netip.MustParseAddr(s) }
func addrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
func route(cidr, iface string) rules.Route {
	return rules.Route{To: netip.MustParsePrefix(cidr), Interface: iface}
}

// examples are the hosts whose complete tables are in testdata, one file each.
var examples = []struct {
	file string
	host rules.Host
}{
	{
		// An eye on two VLANs, with no worker container.
		file: "vlans-only.nft",
		host: rules.Host{
			Management: []string{"eno1"},
			VLANs:      []string{"vlan10", "vlan20"},
		},
	},
	{
		// Everything on one box, at 192.0.2.10. The worker may use one of the two VLANs,
		// the management subnet itself, and one range behind the router.
		file: "single-box.nft",
		host: rules.Host{
			Management: []string{"eno1"},
			VLANs:      []string{"vlan10", "vlan20"},
			Worker: &rules.Worker{
				Bridge:    "panoptes-worker",
				NATS:      []netip.AddrPort{addrPort("192.0.2.10:4222")},
				Agent:     []netip.AddrPort{addrPort("192.0.2.10:8444")},
				Resolvers: []netip.Addr{addr("192.0.2.1")},
				VLANs:     []string{"vlan10"},
				Routed: []rules.Route{
					route("192.0.2.0/24", "eno1"),
					route("198.51.100.0/24", "eno1"),
				},
			},
		},
	},
	{
		// An eye host at a branch, with IPv4 and IPv6. NATS and the agent endpoint are on
		// one remote server, and the databases on another. One range is behind a tunnel.
		file: "remote-central-dual-stack.nft",
		host: rules.Host{
			Management: []string{"eno1", "wg0"},
			VLANs:      []string{"vlan10", "vlan20", "vlan30"},
			Worker: &rules.Worker{
				Bridge:    "panoptes-worker",
				NATS:      []netip.AddrPort{addrPort("203.0.113.5:4222"), addrPort("[2001:db8:5::5]:4222")},
				Agent:     []netip.AddrPort{addrPort("203.0.113.5:8444"), addrPort("[2001:db8:5::5]:8444")},
				Resolvers: []netip.Addr{addr("192.0.2.1"), addr("2001:db8:1::1")},
				Central:   []netip.Addr{addr("203.0.113.6"), addr("2001:db8:5::6")},
				VLANs:     []string{"vlan10", "vlan20", "vlan30"},
				Routed: []rules.Route{
					route("203.0.113.0/24", "wg0"),
					route("2001:db8:5::/48", "wg0"),
				},
			},
		},
	},
	{
		// The smallest network: no VLANs, and only the management subnet is collected.
		file: "management-only.nft",
		host: rules.Host{
			Management: []string{"eth0"},
			Worker: &rules.Worker{
				Bridge: "panoptes-worker",
				NATS:   []netip.AddrPort{addrPort("192.0.2.10:4222")},
				Agent:  []netip.AddrPort{addrPort("192.0.2.10:8444")},
				Routed: []rules.Route{route("192.0.2.0/24", "eth0")},
			},
		},
	},
}

func TestGoldenTables(t *testing.T) {
	for _, ex := range examples {
		t.Run(ex.file, func(t *testing.T) {
			got, err := rules.Table(ex.host)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", ex.file)
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("table changed (-golden +now):\n%s", diff)
			}
		})
	}
}
