//go:build netns

package hostguard

import (
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

func TestNetnsReadMachine(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	here := netnstest.Current(t)
	for _, args := range [][]string{
		{"link", "add", "eno1", "type", "dummy"},
		{"link", "add", "vlan10", "type", "dummy"},
		{"link", "add", "br10", "type", "bridge"},
		{"link", "add", "port", "type", "dummy"},
		{"link", "set", "port", "master", "br10"},
		{"link", "set", "eno1", "up"},
		{"link", "set", "vlan10", "up"},
	} {
		netnstest.Run(t, "ip", args...)
	}
	here.AddAddr(t, "eno1", "192.0.2.10/24")
	here.AddAddr(t, "vlan10", "198.51.100.1/24")
	here.AddAddr(t, "vlan10", "2001:db8:10::1/64")
	netnstest.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	netnstest.Run(t, "ip", "-6", "route", "add", "default", "via", "2001:db8:10::2")

	m, err := readMachine()
	if err != nil {
		t.Fatal(err)
	}
	if got := m.links["port"].master; got != "br10" {
		t.Errorf("master of port = %q, want br10", got)
	}
	if got := m.links["vlan10"].addresses; !slices.Equal(got, addrs("198.51.100.1", "2001:db8:10::1")) {
		t.Errorf("addresses of vlan10 = %v; link-local ones don't count", got)
	}
	slices.Sort(m.defaults)
	if got := slices.Compact(m.defaults); !slices.Equal(got, []string{"eno1", "vlan10"}) {
		t.Errorf("interfaces with a default route = %v, want eno1 over IPv4 and vlan10 over IPv6", got)
	}
}

// Where containers come and go, install.sh mustn't fail for that.
func TestNetnsReadMachineWhileInterfacesComeAndGo(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Restless(t)(func() error {
		_, err := readMachine()
		return err
	})
}
