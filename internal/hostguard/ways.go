package hostguard

import (
	"bufio"
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/melonsmasher/panoptes/internal/eye/dump"
	"github.com/melonsmasher/panoptes/internal/hostguard/config"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

// WorkerBridge is what the Compose files call the bridge that only the worker is connected to.
const WorkerBridge = "panoptes-worker"

// OnVLAN reports whether an interface of this host is on a VLAN of its own, itself or through a port of its bridge. One that the
// default route goes through is how the host is managed, whatever it is.
func OnVLAN(name string) (bool, error) {
	links, err := dump.Whole(netlink.LinkList)
	if err != nil {
		return false, fmt.Errorf("listing interfaces: %w", err)
	}
	at := slices.IndexFunc(links, func(l netlink.Link) bool { return l.Attrs().Name == name })
	if at < 0 {
		return false, fmt.Errorf("there's no interface %s on this host", name)
	}
	m, err := readMachine()
	if err != nil || slices.Contains(m.defaults, name) {
		return false, err
	}
	return slices.ContainsFunc(links, func(l netlink.Link) bool {
		return l.Type() == "vlan" && (l.Attrs().Index == links[at].Attrs().Index || l.Attrs().MasterIndex == links[at].Attrs().Index)
	}), nil
}

// Toward returns the interface that this host reaches a network through.
func Toward(n netip.Prefix) (string, error) {
	links, err := dump.Whole(netlink.LinkList)
	if err != nil {
		return "", fmt.Errorf("listing interfaces: %w", err)
	}
	// The first ones can be the host's own, and those lead nowhere.
	a := n.Addr()
	for range 4 {
		if n.IsSingleIP() || a != n.Addr() {
			routes, err := netlink.RouteGet(a.AsSlice())
			if err != nil || len(routes) == 0 {
				return "", fmt.Errorf("this host has no way to %s", n)
			}
			for _, l := range links {
				if l.Attrs().Index == routes[0].LinkIndex && l.Attrs().Name != "lo" {
					return l.Attrs().Name, nil
				}
			}
		}
		if a = a.Next(); !n.Contains(a) {
			break
		}
	}
	return "", fmt.Errorf("%s is this host's own", n)
}

// WhatAWorkerReaches returns what a worker gets into on this host as long as the configuration says nothing about one, except for the VLANs: the
// networks on the management interfaces, and private ones behind them.
func WhatAWorkerReaches(h rules.Host) ([]rules.Route, error) {
	all, err := readRoutes()
	if err != nil {
		return nil, err
	}
	return whatAWorkerReaches(h, all), nil
}

func whatAWorkerReaches(h rules.Host, all []route) (out []rules.Route) {
	for _, r := range all {
		if !slices.Contains(h.Management, r.iface) {
			continue
		}
		to := []netip.Prefix{r.to}
		if r.to.Bits() == 0 {
			to = nil
			for _, p := range config.Private {
				if p.Addr().Is4() == r.to.Addr().Is4() {
					to = append(to, p)
				}
			}
		}
		for _, p := range to {
			if (rules.Host{Management: h.Management, VLANs: h.VLANs, Worker: &rules.Worker{Bridge: WorkerBridge, NATS: anywhere, Agent: anywhere, Routed: []rules.Route{{To: p, Interface: r.iface}}}}).Validate() == nil {
				out = append(out, rules.Route{To: p, Interface: r.iface})
			}
		}
	}
	slices.SortFunc(out, func(a, b rules.Route) int {
		return cmp.Or(cmp.Compare(a.To.Bits(), b.To.Bits()), a.To.Compare(b.To), cmp.Compare(a.Interface, b.Interface))
	})
	// The widest come first, and one within another says nothing new.
	var kept []rules.Route
	for _, r := range out {
		if !slices.ContainsFunc(kept, func(k rules.Route) bool { return k.Interface == r.Interface && k.To.Contains(r.To.Addr()) }) {
			kept = append(kept, r)
		}
	}
	return kept
}

// anywhere is an address for a section that's only made to look at something else in it.
var anywhere = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")}

// Resolvers returns the DNS servers that a container on this host asks, going by the host's own.
func Resolvers() []netip.Addr {
	for _, path := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		if found := resolversIn(path); len(found) > 0 {
			return found
		}
	}
	return nil
}

func resolversIn(path string) (out []netip.Addr) {
	f, err := os.Open(path) //nolint:gosec // one of the two above
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	for s := bufio.NewScanner(f); s.Scan(); {
		word, address, _ := strings.Cut(strings.TrimSpace(s.Text()), " ")
		a, err := netip.ParseAddr(strings.TrimSpace(address))
		// Docker asks a stub on the host itself, which needs no way out of the container. A zone has no place in the rules.
		if word == "nameserver" && err == nil && a.Zone() == "" && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !slices.Contains(out, a.Unmap()) {
			out = append(out, a.Unmap())
		}
	}
	return out
}
