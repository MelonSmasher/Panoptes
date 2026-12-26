package hostguard

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

// Once there's a section about the worker, it only gets into what that says. So the first one says what it got into before.
func TestWhatAWorkerReachesWithoutASection(t *testing.T) {
	t.Parallel()
	to := func(network, iface string, connected bool) route {
		return route{netip.MustParsePrefix(network), iface, connected}
	}
	got := whatAWorkerReaches(rules.Host{Management: []string{"eno1", "eno2"}, VLANs: []string{"vlan10"}}, []route{
		to("0.0.0.0/0", "eno1", false), to("192.168.1.0/24", "eno1", true), to("203.0.113.0/24", "eno2", true), to("10.9.0.0/16", "eno2", false),
		to("198.51.100.0/24", "vlan10", true), to("172.17.0.0/16", "docker0", true), to("2001:db8::/64", "eno1", true), to("203.0.113.0/24", "eno2", true),
		to("4.0.0.0/6", "eno1", false), // wider than the rules take
	})
	want := []rules.Route{}
	for _, r := range []string{"10.0.0.0/8 eno1", "172.16.0.0/12 eno1", "10.9.0.0/16 eno2", "192.168.0.0/16 eno1", "203.0.113.0/24 eno2", "2001:db8::/64 eno1"} {
		want = append(want, rules.Route{To: netip.MustParsePrefix(r[:len(r)-5]), Interface: r[len(r)-4:]})
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestResolversIn(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("# nameserver 192.0.2.9\nnameserver 127.0.0.53\nnameserver 192.0.2.1\n nameserver 2001:db8::1\nnameserver fe80::1%eno1\nnameserver 192.0.2.1\nsearch example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolversIn(path); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}) {
		t.Errorf("got %v", got)
	}
}
