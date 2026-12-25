package eye

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

// interfaces are those that a config names, with the address space that each is in.
type interfaces map[string]string

func interfacesOf(cfg *enrollv1.EyeConfig) interfaces {
	all := interfaces{}
	for _, i := range cfg.GetInterfaces() {
		if i.GetName() != "" && i.GetAddressSpaceId() != "" {
			all[i.GetName()] = i.GetAddressSpaceId()
		}
	}
	for _, r := range cfg.GetRanges() {
		if a := r.GetAttached(); a.GetInterface() != "" && r.GetAddressSpaceId() != "" {
			all[a.GetInterface()] = r.GetAddressSpaceId()
		}
	}
	return all
}

// elsewhere are the interfaces that are in another address space than this one.
func (all interfaces) elsewhere(space string) (names []string) {
	for name, its := range all {
		if its != space {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// near is a network that the host is in, and on which interface.
type near struct {
	Prefix    netip.Prefix
	Interface string
}

// nearIn returns the attached ranges of an address space that have an address in common with a network.
func nearIn(ranges []*enrollv1.Range, space string, n netip.Prefix) (all []near) {
	for _, r := range ranges {
		if at, ok := prefixOf(r.GetPrefix()); ok && r.GetAttached() != nil && r.GetAddressSpaceId() == space && at.Overlaps(n) {
			all = append(all, near{at, r.GetAttached().GetInterface()})
		}
	}
	return all
}

// waysTo says through which interfaces something may be sent to an address. If the host is in its network, it's only
// that network's. Otherwise a message could leave by the default route while the interface is down: to another host with
// the same address, or to the internet. Without one, it's none that's in another address space.
func waysTo(ip netip.Addr, ranges []near, elsewhere []string) snmp.Ways {
	w := snmp.Ways{Not: elsewhere}
	for _, r := range ranges {
		if r.Prefix.Contains(ip) && !slices.Contains(w.Only, r.Interface) {
			w.Only = append(w.Only, r.Interface)
		}
	}
	return w
}

var errNotOneHost = errors.New("it's not the address of one other host")

// wayOut returns the number of the interface that a message to an address leaves through now, or an error if it mustn't.
// route is collect.WayTo.
func wayOut(guard *sentry, route func(netip.Addr) (collect.Way, error), to netip.Addr, w snmp.Ways) (collect.Way, error) {
	way, err := route(to)
	if err != nil {
		return way, err
	}
	if len(w.Only) > 0 && !slices.Contains(w.Only, way.Interface) {
		return way, fmt.Errorf("it would leave through %s, and the address is on the network of %s", way.Interface, w.Only[0])
	}
	if way.Direct && slices.Contains(w.Not, way.Interface) {
		return way, fmt.Errorf("the address is on the network of %s, which is in another address space", way.Interface)
	}
	return way, guard.allows(way.Interface)
}

// askThrough is wayOut for asking a whole network, which is stricter: nobody has named each of its addresses.
func askThrough(guard *sentry, route func(netip.Addr) (collect.Way, error), containersToo bool) func(netip.Addr, snmp.Ways) (int, error) {
	return func(to netip.Addr, w snmp.Ways) (int, error) {
		way, err := wayOut(guard, route, to, w)
		switch {
		case err != nil:
			return 0, err
		case !way.Host:
			return 0, errNotOneHost
		case way.Containers && !containersToo:
			return 0, fmt.Errorf("interface %s leads to containers on this host", way.Interface)
		case slices.Contains(w.Not, way.Interface):
			return 0, fmt.Errorf("interface %s is in another address space", way.Interface)
		}
		return way.Index, nil
	}
}
