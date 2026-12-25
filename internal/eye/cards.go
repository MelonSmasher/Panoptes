package eye

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"

	"github.com/melonsmasher/panoptes/internal/eye/dump"
)

// maxCards is how many MAC addresses of its own an eye reports. A server has a handful.
const maxCards = 32

// hostMACs returns the MAC addresses of the machine. It only reads what the kernel has.
func hostMACs() ([][]byte, error) {
	links, err := dump.Whole(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("listing the host's interfaces: %w", err)
	}
	return ownMACs(links), nil
}

// ownMACs picks those of the network cards, and of what's made of them: a bridge, a bond or a VLAN can have an
// address of its own. The host's containers and virtual machines are others, and so are the bridges that only they
// are on.
func ownMACs(links []netlink.Link) [][]byte {
	own := map[int]bool{}
	for _, l := range links {
		// The type of a card is "device", and that of what the kernel makes up is what it is, such as "veth".
		own[l.Attrs().Index] = l.Type() == "device" && l.Attrs().EncapType == "ether"
	}
	for changed := true; changed; {
		changed = false
		for _, l := range links {
			a := l.Attrs()
			if master := a.MasterIndex; own[a.Index] && master != 0 && !own[master] {
				own[master], changed = true, true
			}
			if l.Type() == "vlan" && a.NetNsID < 0 && own[a.ParentIndex] && !own[a.Index] {
				own[a.Index], changed = true, true
			}
		}
	}
	var out [][]byte
	for _, l := range links {
		mac := []byte(l.Attrs().HardwareAddr)
		if own[l.Attrs().Index] && len(mac) == 6 && mac[0]&1 == 0 && !bytes.Equal(mac, make([]byte, 6)) {
			out = append(out, mac)
		}
	}
	slices.SortFunc(out, bytes.Compare)
	out = slices.CompactFunc(out, bytes.Equal)
	return out[:min(len(out), maxCards)]
}
