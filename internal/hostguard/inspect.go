package hostguard

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/melonsmasher/panoptes/internal/eye/dump"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

// Inspect compares a configuration with the machine it's for, and reports everything that
// would leave a VLAN unguarded or cut off whoever is installing it. It changes nothing.
func Inspect(h rules.Host) error {
	m, err := readMachine()
	if err != nil {
		return err
	}
	if m.sessions, err = sshSessions("/proc", os.Getpid()); err != nil {
		return err
	}
	return errors.Join(m.problems(h)...)
}

// machine is what Inspect needs to know about a host.
type machine struct {
	links map[string]link // by name
	// defaults are the interfaces that have a default route.
	defaults []string
	// sessions are this host's addresses in the SSH sessions that led to this process. A
	// link-local one has its interface as the zone.
	sessions []netip.Addr
}

type link struct {
	master    string // the bridge, bond or VRF it's part of, if any
	addresses []netip.Addr
}

func (m machine) problems(h rules.Host) []error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	for _, name := range h.Management {
		if _, ok := m.links[name]; !ok {
			bad("there's no management interface %s on this host", name)
		}
	}
	for _, name := range h.VLANs {
		l, ok := m.links[name]
		switch {
		case !ok:
			bad("there's no VLAN interface %s on this host (an alternative name doesn't count)", name)
			continue
		case l.master != "":
			bad("%s is part of %s, so the rules for it wouldn't match its traffic; configure %s instead", name, l.master, l.master)
		case len(l.addresses) == 0:
			bad("the VLAN interface %s has no address", name)
		}
		if slices.Contains(m.defaults, name) {
			bad("the VLAN interface %s has a default route; is it the management interface?", name)
		}
	}
	guarded := h.VLANs
	if h.Worker != nil {
		guarded = append(slices.Clone(guarded), h.Worker.Bridge)
	}
	for _, address := range m.sessions {
		for _, name := range guarded {
			if address.Zone() == name || slices.Contains(m.links[name].addresses, address) {
				bad("you're connected over SSH to %s, on %s, and the guard would cut you off; connect to a management address", address, name)
			}
		}
	}
	return errs
}

// readMachine asks the kernel about the network. It leaves the SSH sessions out.
func readMachine() (machine, error) {
	m := machine{links: map[string]link{}}
	links, err := dump.Whole(netlink.LinkList)
	if err != nil {
		return m, fmt.Errorf("listing interfaces: %w", err)
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	addresses, err := dump.Whole(func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return m, fmt.Errorf("listing addresses: %w", err)
	}
	for _, l := range links {
		info := link{master: names[l.Attrs().MasterIndex]}
		for _, a := range addresses {
			// Every IPv6 interface has a link-local address, so that one says nothing.
			if ip, ok := netip.AddrFromSlice(a.IP); ok && a.LinkIndex == l.Attrs().Index && !ip.IsLinkLocalUnicast() {
				info.addresses = append(info.addresses, ip.Unmap())
			}
		}
		m.links[l.Attrs().Name] = info
	}
	routes, err := dump.Whole(func() ([]netlink.Route, error) { return netlink.RouteList(nil, netlink.FAMILY_ALL) })
	if err != nil {
		return m, fmt.Errorf("listing routes: %w", err)
	}
	for _, r := range routes {
		if r.Dst != nil {
			if ones, _ := r.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		if name := names[r.LinkIndex]; name != "" {
			m.defaults = append(m.defaults, name)
		}
		for _, hop := range r.MultiPath {
			m.defaults = append(m.defaults, names[hop.LinkIndex])
		}
	}
	return m, nil
}

// sshSessions returns this host's address in each SSH session that the process pid was
// started from. sshd puts it in the environment of the shell. sudo removes it for the
// command it runs, but sudo itself and the shell above it still have it.
func sshSessions(proc string, pid int) ([]netip.Addr, error) {
	var found []netip.Addr
	for pid > 1 {
		dir := filepath.Join(proc, strconv.Itoa(pid))
		env, envErr := os.ReadFile(filepath.Join(dir, "environ")) //nolint:gosec // it's under /proc
		status, err := os.ReadFile(filepath.Join(dir, "status"))  //nolint:gosec // it's under /proc
		if err := errors.Join(envErr, err); errors.Is(err, fs.ErrNotExist) {
			break // the process has ended, and the chain with it
		} else if err != nil {
			return nil, fmt.Errorf("looking for the SSH session: %w", err)
		}
		for entry := range bytes.SplitSeq(env, []byte{0}) {
			value, ok := bytes.CutPrefix(entry, []byte("SSH_CONNECTION="))
			// The client's address and port, then this host's.
			fields := strings.Fields(string(value))
			if !ok || len(fields) != 4 {
				continue
			}
			a, err := netip.ParseAddr(fields[2])
			if err == nil && !slices.Contains(found, a.Unmap()) {
				found = append(found, a.Unmap())
			}
		}
		pid = 0
		for line := range strings.Lines(string(status)) {
			if parent, ok := strings.CutPrefix(line, "PPid:"); ok {
				pid, _ = strconv.Atoi(strings.TrimSpace(parent))
			}
		}
	}
	return found, nil
}
