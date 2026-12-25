//go:build netns

package collect

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// Who could get what's sent to an address: everybody who answers for it, and whoever the kernel remembers there.
func TestNetnsWhoHas(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host, one, two := netnstest.New(t), netnstest.New(t), netnstest.New(t)
	netnstest.Join(t, host, "p1", one, "eth0")
	netnstest.Join(t, host, "p2", two, "eth0")
	run := func(ns *netnstest.NS, args string) { t.Helper(); ns.Run(t, "ip", strings.Fields(args)...) }
	run(host, "link add lan type bridge")
	for _, port := range []string{"p1", "p2"} {
		run(host, "link set "+port+" master lan")
	}
	run(host, "link set lan up")
	host.AddAddr(t, "lan", "192.0.2.1/24")
	one.AddAddr(t, "eth0", "192.0.2.10/24")
	run(one, "link set eth0 address 00:00:5e:00:53:01")
	run(two, "link set eth0 address 00:00:5e:00:53:02")
	run(two, "link set eth0 up")

	is := func(what, ip, want string) {
		t.Helper()
		host.Do(t, func() {
			all, err := WhoHas(t.Context(), netip.MustParseAddr(ip))
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
			var got []string
			for _, m := range all {
				got = append(got, m.String()[15:])
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%s: %q has it, want %q", what, got, want)
			}
		})
	}
	is("one has it", "192.0.2.10", "01")
	if out := host.Run(t, "ip", "neigh", "show", "192.0.2.10"); strings.Contains(out, "53:01") {
		t.Errorf("asking has filled the host's own cache: %s", out)
	}
	is("nobody has it", "192.0.2.77", "")
	two.AddAddr(t, "eth0", "192.0.2.10/24")
	is("two have it", "192.0.2.10", "01 02")
	run(one, "addr del 192.0.2.10/24 dev eth0")
	is("it has gone to the other one", "192.0.2.10", "02")
	run(host, "neigh replace 192.0.2.10 lladdr 00:00:5e:00:53:01 nud stale dev lan")
	is("the kernel would still send to the first one", "192.0.2.10", "01 02")

	host.Do(t, func() {
		for _, ip := range []string{"198.51.100.1", "2001:db8::1"} {
			if _, err := WhoHas(t.Context(), netip.MustParseAddr(ip)); !errors.Is(err, ErrNotAttached) {
				t.Errorf("%s: %v, want %v", ip, err, ErrNotAttached)
			}
		}
	})
}
