package eye

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/dump"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// sentry decides whether the eye may collect at all, and on which interfaces.
type sentry struct {
	// dir is where the host's guard writes its status.
	dir string

	mu         sync.Mutex
	management []string
	// chosen means that somebody has said which the management interfaces are. Otherwise, the guard knows better.
	chosen bool
	uses   []string // the interfaces that are being collected on
	held   bool
}

// hold keeps everything from being sent, also once the guard is back, until it's called again with false.
func (s *sentry) hold(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = on
}

var errHeld = errors.New("the guard is back, and the eye hasn't looked at its config again yet")

// allows returns an error unless the eye may send through an interface right now.
func (s *sentry) allows(name string) error {
	now, err := status.Read(s.dir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held {
		return errHeld
	}
	management := s.management
	if !s.chosen && len(now.Management) > 0 {
		management = now.Management
	}
	if !now.Guards(name) && !slices.Contains(management, name) {
		return notGuarded(name)
	}
	return nil
}

// set says which interfaces are used from now on.
func (s *sentry) set(management, uses []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.management, s.uses = management, uses
}

// check returns an error unless the guard is in place right now, and covers every interface
// that's being collected on. It reads the status every time, because a run asks about once a
// second and has to stop soon after the guard does.
func (s *sentry) check() error {
	now, err := status.Read(s.dir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held {
		return errHeld
	}
	for _, name := range s.uses {
		if !now.Guards(name) && !slices.Contains(s.management, name) {
			return fmt.Errorf("%w: interface %s isn't one of its VLAN interfaces any more", status.ErrFailed, name)
		}
	}
	return nil
}

// guardState puts the error of status.Read in the contract's terms.
func guardState(err error) eyev1.GuardState {
	switch {
	case err == nil:
		return eyev1.GuardState_GUARD_STATE_OK
	case errors.Is(err, status.ErrStale):
		return eyev1.GuardState_GUARD_STATE_STALE
	case errors.Is(err, status.ErrFailed):
		return eyev1.GuardState_GUARD_STATE_FAILED
	}
	return eyev1.GuardState_GUARD_STATE_MISSING
}

const egressRefresh = 30 * time.Second

// hostLooker caches per-target RouteGet results across 1s look ticks so unchanged targets do not
// repeat netlink route lookups every second. Cache entries invalidate when host links or
// management interfaces change, or after egressRefresh.
type hostLooker struct {
	linkList  func() ([]netlink.Link, error)
	routeList func() ([]netlink.Route, error)
	routeGet  func(net.IP) ([]netlink.Route, error)
	now       func() time.Time

	mu             sync.Mutex
	refreshedAt    time.Time
	prevNames      map[int]string
	prevManagement []string
	egress         map[netip.Addr]string
}

func newHostLooker() *hostLooker {
	return &hostLooker{
		linkList: func() ([]netlink.Link, error) { return dump.Whole(netlink.LinkList) },
		routeList: func() ([]netlink.Route, error) {
			return dump.Whole(func() ([]netlink.Route, error) { return netlink.RouteList(nil, netlink.FAMILY_ALL) })
		},
		routeGet: netlink.RouteGet,
		now:      time.Now,
		egress:   map[netip.Addr]string{},
	}
}

func (h *hostLooker) look(management []string, targets []netip.Addr) (surroundings, error) {
	around := surroundings{
		Management: slices.Clone(management), Parents: map[string]string{}, Egress: map[netip.Addr]string{},
	}
	links, err := h.linkList()
	if err != nil {
		return around, fmt.Errorf("listing the host's interfaces: %w", err)
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	for _, l := range links {
		if l.Type() == "vlan" && l.Attrs().NetNsID < 0 { // otherwise the port is in another namespace
			around.Parents[l.Attrs().Name] = names[l.Attrs().ParentIndex]
		}
	}
	around.Tags = tags(links, around.Parents)
	if len(management) == 0 {
		routes, err := h.routeList()
		if err != nil {
			return around, fmt.Errorf("listing the host's routes: %w", err)
		}
		for _, r := range routes {
			if r.Dst != nil {
				if ones, _ := r.Dst.Mask.Size(); ones != 0 {
					continue
				}
			}
			around.Management = append(around.Management, names[r.LinkIndex])
			for _, hop := range r.MultiPath {
				around.Management = append(around.Management, names[hop.LinkIndex])
			}
		}
		around.Management = slices.DeleteFunc(around.Management, func(name string) bool { return name == "" })
	}
	slices.Sort(around.Management)
	around.Management = slices.Compact(around.Management)

	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	stale := h.refreshedAt.IsZero() ||
		now.Sub(h.refreshedAt) >= egressRefresh ||
		!maps.Equal(names, h.prevNames) ||
		!slices.Equal(around.Management, h.prevManagement)
	if stale {
		clear(h.egress)
		h.prevNames = names
		h.prevManagement = slices.Clone(around.Management)
		h.refreshedAt = now
	}
	for _, a := range targets {
		name, ok := h.egress[a]
		if !ok {
			if routes, err := h.routeGet(a.AsSlice()); err == nil && len(routes) > 0 {
				name = names[routes[0].LinkIndex]
			}
			h.egress[a] = name
		}
		if name != "" {
			around.Egress[a] = name
		}
	}
	if len(h.egress) > len(targets)+64 {
		keep := make(map[netip.Addr]string, len(targets))
		for _, a := range targets {
			if name, ok := h.egress[a]; ok {
				keep[a] = name
			}
		}
		h.egress = keep
	}
	return around, nil
}

// lookAround reads what a plan has to know about the host from the kernel, which needs no
// privileges. targets are the addresses whose egress matters. If management is empty, nobody
// has said which the management interfaces are. Then they're the ones with a default route: a
// VLAN interface never has one, and hostguard's own check insists on that.
func lookAround(management []string, targets []netip.Addr) (surroundings, error) {
	return newHostLooker().look(management, targets)
}

// tags returns the numbers of the VLANs that VLAN interfaces are for, by the interface's name.
// One that's on another VLAN interface isn't there: the switches go by the tag outside of its
// own.
func tags(links []netlink.Link, parents map[string]string) map[string]uint32 {
	out := map[string]uint32{}
	for _, l := range links {
		v, ok := l.(*netlink.Vlan)
		if !ok || v.VlanId <= 0 {
			continue
		}
		name := v.Attrs().Name
		if _, stacked := parents[parents[name]]; !stacked {
			out[name] = uint32(v.VlanId) //nolint:gosec // it's at most 4094
		}
	}
	return out
}

// directory remembers the addresses of the central services that the eye talks to, so that
// they can be left alone.
type directory struct {
	mu    sync.Mutex
	hosts map[string][]netip.Addr
}

// update looks up the hosts in these URLs. An address that a name had before still counts as
// the service's: some names give another part of their addresses each time, and every change
// here means a new plan, which cuts off the sweeps that are running.
func (d *directory) update(ctx context.Context, urls []string) {
	hosts := map[string][]netip.Addr{}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		name := u.Hostname()
		if a, err := netip.ParseAddr(name); err == nil {
			hosts[name] = []netip.Addr{a.Unmap().WithZone("")}
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		cancel()
		if err != nil {
			found = nil
		}
		d.mu.Lock()
		all := slices.Clone(d.hosts[name])
		d.mu.Unlock()
		for _, a := range found {
			if a = a.Unmap().WithZone(""); !slices.Contains(all, a) {
				all = append(all, a)
			}
		}
		hosts[name] = all
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hosts = hosts
}

// addresses returns all of them, in order.
func (d *directory) addresses() []netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	var all []netip.Addr
	for _, list := range d.hosts {
		all = append(all, list...)
	}
	slices.SortFunc(all, netip.Addr.Compare)
	return slices.Compact(all)
}
