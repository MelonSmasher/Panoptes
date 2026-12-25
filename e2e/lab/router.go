package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"

	"github.com/vishvananda/netlink"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// router is the SNMP side of the lab's router: which interfaces it has, and whom it knows by ARP.
//
// Behind it is the annex, a network that the eye only reaches through it. Its hosts are played by
// the router itself: POST /address?add=198.51.100.77/24 has it answer for one of them.
type router struct {
	h *host
	// annex is its own address there. Invalid if there's no annex.
	annex netip.Prefix

	agent *snmptest.Agent

	mu    sync.Mutex
	known []neighborEntry
	conn  *net.UDPConn // nil while it's quiet
}

// neighborEntry is somebody that the router knows by ARP.
type neighborEntry struct {
	iface   int
	ip, mac string
}

// The router's interfaces.
const (
	lanIndex   = 1
	annexIndex = 2
)

func newRouter(h *host, annex netip.Prefix) *router {
	r := &router{h: h, annex: annex, agent: newAgent(), known: []neighborEntry{
		{lanIndex, "192.0.2.3", "00:1c:73:00:00:03"}, {lanIndex, "192.0.2.4", "00:1c:73:00:00:04"},
		{lanIndex, "192.0.2.15", "00:04:13:00:00:15"}, {lanIndex, "192.0.2.16", "00:04:13:00:00:16"}, {lanIndex, "192.0.2.17", "00:0b:86:00:00:17"},
	}}
	r.tell()
	return r
}

// tell gives the agent new tables.
func (r *router) tell() {
	v := system("Example Router OS 3.2", "1.3.6.1.4.1.32473.2.1", "router-1", "the lab")
	iface(v, lanIndex, "lan0", "office", 6, r.h.mac, true)
	ownAddress(v, lanIndex, r.h.ip)
	if r.annex.IsValid() {
		iface(v, annexIndex, "lan1", "annex", 6, r.h.mac, true)
		ownAddress(v, annexIndex, r.annex)
	}
	for _, k := range r.known {
		v.Row(ipNetMedia, fmt.Sprintf("%d.%s", k.iface, k.ip), snmptest.Columns{
			1: snmptest.Int(int64(k.iface)), 2: snmptest.MAC(k.mac), 3: snmptest.IP(k.ip), 4: snmptest.Int(3),
		})
	}
	r.agent.SetViews(map[string]*snmptest.View{"": v})
}

// meet has the router know somebody in the annex by ARP.
func (r *router) meet(ip, mac string) error {
	at, err := netip.ParseAddr(ip)
	if err != nil {
		return err
	}
	if _, err := net.ParseMAC(mac); err != nil {
		return err
	}
	if !r.annex.Contains(at) {
		return fmt.Errorf("%s isn't in the annex", ip)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.known = append(r.known, neighborEntry{annexIndex, ip, mac})
	r.tell()
	return nil
}

// answer turns the agent on or off. While it's off, nothing listens for SNMP, and the router still
// carries packets, as when somebody has changed its settings.
func (r *router) answer(on bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case on == (r.conn != nil):
		return nil
	case !on:
		err := r.conn.Close()
		r.conn = nil
		return err
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.h.ip.Addr(), 161)))
	if err != nil {
		return err
	}
	r.conn = conn
	go r.agent.Answer(conn)
	return nil
}

func (r *router) run(ctx context.Context) error {
	if r.annex.IsValid() {
		if err := r.h.addAddress(r.annex); err != nil {
			return err
		}
	}
	if err := r.answer(true); err != nil {
		return err
	}
	<-ctx.Done()
	return r.answer(false)
}

// addRoute has the host reach a network through a router, such as 198.51.100.0/24,192.0.2.1.
func (h *host) addRoute(to netip.Prefix, via netip.Addr) error {
	link, err := netlink.LinkByName(h.iface)
	if err != nil {
		return err
	}
	slog.Info("a route", "to", to.String(), "via", via.String())
	return netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index, Gw: via.AsSlice(), Dst: &net.IPNet{IP: to.Addr().AsSlice(), Mask: net.CIDRMask(to.Bits(), to.Addr().BitLen())},
	})
}

var errNoRouter = errors.New("this host isn't a router")
