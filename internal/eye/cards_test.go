package eye

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

// A server with three cards: one in a bridge that has an address of its own, two in a bond with a VLAN, and one
// that's not plugged in. It also runs containers and a virtual machine.
func TestOwnMACs(t *testing.T) {
	t.Parallel()
	attrs := func(index int, name string, last byte, more func(*netlink.LinkAttrs)) netlink.LinkAttrs {
		a := netlink.NewLinkAttrs()
		a.Index, a.Name, a.EncapType, a.HardwareAddr, a.NetNsID = index, name, "ether", net.HardwareAddr{0, 0, 0x5e, 0, 0x53, last}, -1
		if more != nil {
			more(&a)
		}
		return a
	}
	in := func(master int) func(*netlink.LinkAttrs) {
		return func(a *netlink.LinkAttrs) { a.MasterIndex = master }
	}
	on := func(parent int) func(*netlink.LinkAttrs) {
		return func(a *netlink.LinkAttrs) { a.ParentIndex = parent }
	}
	links := []netlink.Link{
		&netlink.Device{LinkAttrs: attrs(1, "lo", 0, func(a *netlink.LinkAttrs) { a.EncapType, a.HardwareAddr = "loopback", make([]byte, 6) })},
		&netlink.Device{LinkAttrs: attrs(2, "eno1", 0x02, in(10))},
		&netlink.Device{LinkAttrs: attrs(3, "eno2", 0x03, in(11))},
		&netlink.Device{LinkAttrs: attrs(4, "eno3", 0x03, in(11))}, // a bond gives its ports the same address
		&netlink.Device{LinkAttrs: attrs(5, "wlan0", 0x05, nil)},
		&netlink.Device{LinkAttrs: attrs(6, "ib0", 0x06, func(a *netlink.LinkAttrs) { a.HardwareAddr = make([]byte, 20) })},
		&netlink.Bridge{LinkAttrs: attrs(10, "br0", 0x10, nil)},
		&netlink.Bond{LinkAttrs: attrs(11, "bond0", 0x03, in(12))},
		&netlink.Bridge{LinkAttrs: attrs(12, "br1", 0x12, nil)},
		&netlink.Vlan{LinkAttrs: attrs(13, "br0.30", 0x13, on(10))},
		&netlink.Vlan{LinkAttrs: attrs(14, "vlan9", 0x14, func(a *netlink.LinkAttrs) { a.ParentIndex, a.NetNsID = 2, 7 })}, // on a card of another namespace
		&netlink.Bridge{LinkAttrs: attrs(20, "docker0", 0x20, nil)},
		&netlink.Veth{LinkAttrs: attrs(21, "veth1", 0x21, in(20))},
		&netlink.Tuntap{LinkAttrs: attrs(22, "vnet0", 0x22, in(10))},
		&netlink.Dummy{LinkAttrs: attrs(23, "dummy0", 0x23, nil)},
	}
	var got []string
	for _, m := range ownMACs(links) {
		got = append(got, net.HardwareAddr(m).String()[12:])
	}
	if want := "53:02 53:03 53:05 53:10 53:12 53:13"; strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
	if n := len(ownMACs(nil)); n != 0 {
		t.Errorf("%d without any interface", n)
	}
}
