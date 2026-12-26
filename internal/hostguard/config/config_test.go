package config_test

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/melonsmasher/panoptes/internal/hostguard/config"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

const examplePath = "../../../deploy/install/hostguard.example.toml"

var sameAddresses = cmpopts.EquateComparable(netip.Addr{}, netip.AddrPort{}, netip.Prefix{})

// TestExample keeps the example that people copy working, and covers every setting.
func TestExample(t *testing.T) {
	t.Parallel()
	got, err := config.Load(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(b)); got.SHA256 != sum || got.LeaveLimits || !strings.Contains(string(b), "\nraise_neighbor_limits = true\n") {
		t.Errorf("the example has the hash %s, want %s, and leaves the limits alone: %t", got.SHA256, sum, got.LeaveLimits)
	}
	want := rules.Host{
		Management: []string{"eno1"},
		VLANs:      []string{"vlan10", "vlan20"},
		Worker: &rules.Worker{
			Bridge:    "panoptes-worker",
			NATS:      []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:4222")},
			Agent:     []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:8444")},
			Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
			VLANs:     []string{"vlan10"},
			Routed: []rules.Route{
				{To: netip.MustParsePrefix("192.0.2.0/24"), Interface: "eno1"},
				{To: netip.MustParsePrefix("198.51.100.0/24"), Interface: "eno1"},
			},
		},
	}
	if diff := cmp.Diff(want, got.Host, sameAddresses, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("the example reads differently (-want +got):\n%s", diff)
	}
}

func TestNoWorker(t *testing.T) {
	t.Parallel()
	got, err := config.Parse("management_interfaces = ['eth0', ]\nvlan_interfaces = []") // the web UI's command leaves such a comma
	if err != nil {
		t.Fatal(err)
	}
	if got.Worker != nil {
		t.Errorf("worker = %+v, want none", got.Worker)
	}
}

func TestRaiseNeighborLimits(t *testing.T) {
	t.Parallel()
	for setting, leave := range map[string]bool{"": false, "raise_neighbor_limits = true": false, "raise_neighbor_limits = false": true} {
		got, err := config.Parse("management_interfaces = ['eth0']\nvlan_interfaces = ['vlan10']\n" + setting)
		if err != nil || got.LeaveLimits != leave {
			t.Errorf("%q leaves the limits alone: %t, %v, want %t", setting, got.LeaveLimits, err, leave)
		}
	}
}

func TestIPv6(t *testing.T) {
	t.Parallel()
	got, err := config.Parse(`
management_interfaces = ["eth0"]
vlan_interfaces = []
[worker]
bridge = "br0"
nats = ["[2001:db8::5]:4222"]
agent_endpoint = ["[2001:db8::5]:8444"]
resolvers = ["2001:db8::1"]
[[worker.routed]]
cidr = "2001:db8:1::/48"
interface = "eth0"
`)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParsePrefix("2001:db8:1::/48"); got.Worker.Routed[0].To != want {
		t.Errorf("routed range = %s, want %s", got.Worker.Routed[0].To, want)
	}
}

func TestMistakes(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}
	example := string(b)
	for name, tc := range map[string]struct {
		old, new string // the change to the example
		want     string // what the error has to mention
	}{
		"not TOML":            {"[worker]", "[worker", "line"},
		"misspelled key":      {"\nvlan_interfaces = [\"vlan10\", \"vlan20\"]", "\nvlan_interface = [\"vlan10\", \"vlan20\"]", "unknown setting vlan_interface"},
		"missing VLANs":       {"\nvlan_interfaces = [\"vlan10\", \"vlan20\"]", "\n", "vlan_interfaces is missing"},
		"misspelled in a sub": {"cidr = \"192.0.2.0/24\"", "cidr = \"192.0.2.0/24\"\nvia = \"192.0.2.1\"", "unknown setting worker.routed.via"},
		"NATS without a port": {"192.0.2.10:4222", "192.0.2.10", "line"},
		"NATS by name":        {"192.0.2.10:4222", "nats.example:4222", "line"},
		"bad CIDR":            {"198.51.100.0/24", "198.51.100.0", "line"},
		"validated":           {"192.0.2.0/24", "192.0.2.7/24", "host bits"},
		"not a yes or no":     {"raise_neighbor_limits = true", "raise_neighbor_limits = \"no\"", "raise_neighbor_limits"},
		"wrong type":          {"bridge = \"panoptes-worker\"", "bridge = [\"panoptes-worker\"]", "bridge"},
		"no routed interface": {"cidr = \"192.0.2.0/24\"\ninterface = \"eno1\"", "cidr = \"192.0.2.0/24\"", "isn't an interface name"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !strings.Contains(example, tc.old) {
				t.Fatalf("the example no longer has %q", tc.old)
			}
			h, err := config.Parse(strings.Replace(example, tc.old, tc.new, 1))
			if err == nil {
				t.Fatalf("accepted, want an error with %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to mention %q", err, tc.want)
			}
			if diff := cmp.Diff(config.Config{}, h, sameAddresses); diff != "" {
				t.Errorf("a configuration came with the error:\n%s", diff)
			}
		})
	}
}

func TestLoadNamesTheFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "hostguard.toml")
	if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("missing file: %v, want an error that names it", err)
	}
	if err := os.WriteFile(path, []byte("nonsense"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("broken file: %v, want an error that names it", err)
	}
}
