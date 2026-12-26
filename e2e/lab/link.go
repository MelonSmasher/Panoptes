package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// plugIn makes the host's VLAN interface, with its MAC address and its address.
func (h *host) plugIn() error {
	cable, err := netlink.LinkByName(h.cable)
	if err != nil {
		return err
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name, attrs.ParentIndex, attrs.HardwareAddr = h.iface, cable.Attrs().Index, h.mac
	if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: attrs, VlanId: h.vlan}); err != nil {
		return err
	}
	if h.ip.IsValid() {
		if err := h.addAddress(h.ip); err != nil {
			return err
		}
	}
	if err := h.plugInMore(); err != nil {
		return err
	}
	return h.setUp(!h.off)
}

// plugInMore makes an interface for each of the other hosts. They're on top of the VLAN
// interface, so turning that one off takes all of them off the network.
func (h *host) plugInMore() error {
	if h.more == 0 {
		return nil
	}
	below, err := netlink.LinkByName(h.iface)
	if err != nil {
		return err
	}
	for i := 1; i <= h.more; i++ {
		mac, ip := h.nth(i)
		attrs := netlink.NewLinkAttrs()
		attrs.Name, attrs.ParentIndex, attrs.HardwareAddr = fmt.Sprintf("host%d", i), below.Attrs().Index, mac
		link := &netlink.Macvlan{LinkAttrs: attrs, Mode: netlink.MACVLAN_MODE_BRIDGE}
		if err := netlink.LinkAdd(link); err != nil {
			return fmt.Errorf("%s: %w", attrs.Name, err)
		}
		if err := netlink.AddrReplace(link, address(ip)); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(link); err != nil && !errors.Is(err, unix.ENETDOWN) {
			return err
		}
	}
	return nil
}

// nth returns the addresses of one of the other hosts.
func (h *host) nth(i int) (net.HardwareAddr, netip.Prefix) {
	mac, ip := slices.Clone(h.mac), h.ip.Addr()
	mac[len(mac)-1] += byte(i) //nolint:gosec // parseHost has checked that it fits
	for range i {
		ip = ip.Next()
	}
	return mac, netip.PrefixFrom(ip, h.ip.Bits())
}

func (h *host) addAddress(p netip.Prefix) error {
	link, err := netlink.LinkByName(h.iface)
	if err != nil {
		return err
	}
	return netlink.AddrReplace(link, address(p))
}

func (h *host) removeAddress(p netip.Prefix) error {
	link, err := netlink.LinkByName(h.iface)
	if err != nil {
		return err
	}
	return netlink.AddrDel(link, address(p))
}

func address(p netip.Prefix) *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
}

func (h *host) setUp(up bool) error {
	link, err := netlink.LinkByName(h.iface)
	if err != nil {
		return err
	}
	if up {
		return netlink.LinkSetUp(link)
	}
	if err := netlink.LinkSetDown(link); err != nil {
		return err
	}
	return hangUp(link)
}

// hangUp ends the TCP connections from an interface's addresses. Otherwise they'd still be there
// when it's up again, and could take minutes to notice.
func hangUp(link netlink.Link) error {
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	sockets, err := netlink.SocketDiagTCP(unix.AF_INET)
	if err != nil {
		return err
	}
	for _, s := range sockets {
		if slices.ContainsFunc(addrs, func(a netlink.Addr) bool { return a.IP.Equal(s.ID.Source) }) {
			from := &net.TCPAddr{IP: s.ID.Source, Port: int(s.ID.SourcePort)}
			to := &net.TCPAddr{IP: s.ID.Destination, Port: int(s.ID.DestinationPort)}
			if err := netlink.SocketDestroy(from, to); err != nil && !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("ending the connection to %s: %w", to, err)
			}
		}
	}
	return nil
}

// listen opens a UDP socket on a port of the VLAN interface alone, whether or not it has an
// address yet.
func (h *host) listen(ctx context.Context, port string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) (err error) {
		ctrlErr := c.Control(func(fd uintptr) {
			for _, opt := range []int{unix.SO_REUSEADDR, unix.SO_BROADCAST} {
				if err == nil {
					err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt, 1) //nolint:gosec // a file descriptor
				}
			}
			if err == nil {
				err = unix.BindToDevice(int(fd), h.iface) //nolint:gosec // a file descriptor
			}
		})
		if err == nil {
			err = ctrlErr
		}
		return err
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort("0.0.0.0", port))
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	return conn, nil
}

// retry calls f until it works or a minute has passed.
func retry(ctx context.Context, f func() error) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		err := f()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(200 * time.Millisecond):
		}
	}
}
