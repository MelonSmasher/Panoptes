package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/melonsmasher/panoptes/internal/eye/dump"
)

// ErrNotAttached means that no network of the host has the address. Nobody can see then which MAC address it has.
var ErrNotAttached = errors.New("the host isn't attached to a network with this address")

const (
	// whoHasTries is how often everybody on the link is asked, each time for whoHasWait.
	whoHasTries = 3
	whoHasWait  = 400 * time.Millisecond
)

// WhoHas asks who has an IPv4 address on a network that the host is attached to, by ARP. It returns every MAC
// address that answers, in order, and none if nobody does. What the host's own ARP cache has for the address is
// one of them too: until the kernel has looked again, that's where it sends.
//
// It's for something that must only go to one device, right before it's sent. The caller has to know that the
// address may be asked. Anybody on the link can answer, so it says who could get it, and not who that is.
func WhoHas(ctx context.Context, ip netip.Addr) ([]net.HardwareAddr, error) {
	return whoHas(ctx, ip, false)
}

// WhoHasAll is the same, and doesn't stop at the first answer. Somebody who saves power, or has a lot to do, can take longer than the others,
// or miss a question. If nobody answers, what the host's ARP cache has doesn't count: that's who had the address. It takes over a second.
func WhoHasAll(ctx context.Context, ip netip.Addr) ([]net.HardwareAddr, error) {
	return whoHas(ctx, ip, true)
}

func whoHas(ctx context.Context, ip netip.Addr, all bool) ([]net.HardwareAddr, error) {
	ip = ip.Unmap()
	if !ip.Is4() {
		return nil, ErrNotAttached
	}
	host, err := readHost()
	if err != nil {
		return nil, err
	}
	link, own, ok := host.toward(ip)
	if !ok {
		return nil, ErrNotAttached
	}
	conn, err := openPacket(link, arpReplies)
	if err != nil {
		return nil, linkError(link.name, err)
	}
	var mu sync.Mutex
	found := map[macAddr]bool{}
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, maxFrame)
		for {
			n, err := conn.Receive(buf)
			if err != nil {
				done <- err
				return
			}
			if p, ok := parseARP(buf[:n]); ok && p.op == arpReply && p.senderIP == ip && p.targetIP == own && p.senderMAC.host() {
				mu.Lock()
				if len(found) < maxMACsPerIP {
					found[p.senderMAC] = true
				}
				mu.Unlock()
			}
		}
	}()
	err = func() error {
		from := macAddr(link.mac)
		frame := appendARP(nil, from, broadcastMAC, arpPacket{op: arpRequest, senderMAC: from, senderIP: own, targetIP: ip})
		for range whoHasTries {
			if err := conn.Send(frame); err != nil {
				return linkError(link.name, err)
			}
			select {
			case <-time.After(whoHasWait): // a second one can answer later than the first
			case <-ctx.Done():
				return context.Cause(ctx)
			case err := <-done:
				return linkError(link.name, err)
			}
			mu.Lock()
			answered := len(found) > 0 && !all
			mu.Unlock()
			if answered {
				return nil
			}
		}
		return nil
	}()
	_ = conn.Close()
	if err != nil {
		return nil, err
	}
	cached, err := inCache(link.index, ip)
	if err != nil {
		return nil, err
	}
	mu.Lock()
	defer mu.Unlock()
	if cached.host() && (len(found) > 0 || !all) {
		found[cached] = true
	}
	var macs []net.HardwareAddr
	for m := range found {
		macs = append(macs, net.HardwareAddr(slices.Clone(m[:])))
	}
	slices.SortFunc(macs, func(a, b net.HardwareAddr) int { return slices.Compare(a, b) })
	return macs, nil
}

// toward returns the interface that's in an address's network, and the host's own address there. If there are
// several, it's the one with the smallest network, as in the host's routing table.
func (h hostState) toward(ip netip.Addr) (link hostLink, own netip.Addr, ok bool) {
	best := -1
	for _, l := range h.links {
		if l.container() || !l.ready || len(l.mac) != 6 {
			continue
		}
		for _, a := range l.addrs {
			if a.Contains(ip) && !a.IsSingleIP() && a.Bits() > best {
				link, own, best = l, a.Addr(), a.Bits()
			}
		}
	}
	return link, own, best >= 0
}

// inCache returns the MAC address that the kernel sends to for an address, or zeros if it would have to ask.
func inCache(index int, ip netip.Addr) (mac macAddr, err error) {
	list, err := dump.Whole(func() ([]netlink.Neigh, error) { return netlink.NeighList(index, netlink.FAMILY_V4) })
	if err != nil {
		return mac, fmt.Errorf("reading the host's ARP cache: %w", err)
	}
	for _, n := range list {
		at, ok := netip.AddrFromSlice(n.IP)
		if ok && at.Unmap() == ip && len(n.HardwareAddr) == 6 && n.State&(netlink.NUD_INCOMPLETE|netlink.NUD_FAILED|netlink.NUD_NOARP) == 0 {
			return macAddr(n.HardwareAddr), nil
		}
	}
	return mac, nil
}
