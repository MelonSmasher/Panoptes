package eye

import (
	"net/netip"
	"slices"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/home"
)

// homesFile is which networks are the eye's own.
const homesFile = "networks.json"

// knownNetworks puts the networks of a config in terms of home, and says which are over. One without an ID or an interface makes no sense.
func knownNetworks(cfg *enrollv1.EyeConfig) (known []home.Known, over []string) {
	for _, n := range cfg.GetNetworks() {
		switch {
		case n.GetNetworkId() == "":
		case n.GetOver():
			over = append(over, n.GetNetworkId())
		case n.GetInterface() != "":
			known = append(known, home.Known{
				ID: n.GetNetworkId(), Interface: n.GetInterface(), Gateways: neighborsOf(n.GetGateways()), Members: neighborsOf(n.GetMembers()), UnknownYet: n.GetUnknownYet(),
			})
		}
	}
	return known, over
}

func neighborsOf(list []*enrollv1.KnownNetwork_Neighbor) (out []collect.Neighbor) {
	for _, n := range list {
		if o, ok := collect.NeighborOf(n.GetIp(), n.GetMac()); ok {
			out = append(out, o)
		}
	}
	return out
}

// recognize has the eye go by the networks of its config.
func (s *service) recognize(cfg *enrollv1.EyeConfig) {
	if s.home == nil {
		return
	}
	known, over := knownNetworks(cfg)
	var devices []string
	for _, d := range cfg.GetInfrastructureDevices() {
		devices = append(devices, d.GetInfrastructureDeviceId())
	}
	for _, d := range cfg.GetSingleDevices() {
		devices = append(devices, d.GetTarget().GetDeviceId())
	}
	var never []netip.Prefix // in whichever address space: there are others to ask
	for _, x := range cfg.GetExclusions() {
		if p, ok := prefixOf(x.GetPrefix()); ok {
			never = append(never, p)
		}
	}
	var interfaces []string
	for _, r := range cfg.GetRanges() {
		if name := r.GetAttached().GetInterface(); name != "" {
			interfaces = append(interfaces, name)
		}
	}
	s.home.Set(home.Settings{Networks: known, Over: over, Devices: devices, Interfaces: interfaces, Excluded: func(ip netip.Addr) bool {
		return slices.ContainsFunc(never, func(p netip.Prefix) bool { return p.Contains(ip) })
	}})
}

// singleAt is the ID of the single device that a config has at an address, or "".
func singleAt(cfg *enrollv1.EyeConfig, space string, at netip.Addr) string {
	for _, d := range cfg.GetSingleDevices() {
		if ip, ok := netip.AddrFromSlice(d.GetTarget().GetIp()); ok && ip.Unmap() == at && d.GetTarget().GetAddressSpaceId() == space {
			return d.GetTarget().GetDeviceId()
		}
	}
	return ""
}

// sweepOn has the eye look for everybody on an interface now.
func (s *service) sweepOn(name string) {
	ranges := s.situation().plan.collect.Ranges
	s.runner.trigger(func(c collector) bool {
		return c.method == arpSweep && slices.ContainsFunc(ranges, func(r collect.Range) bool { return r.ID == c.rng && r.Interface == name })
	})
}

// swept tells home who has answered a whole sweep.
func (s *service) swept(name string, c *envelopev1.SnapshotChunk) {
	if s.home == nil {
		return
	}
	var all []collect.Neighbor
	for _, r := range c.GetArpSweep().GetRows() {
		if n, ok := collect.NeighborOf(r.GetIp(), r.GetMac()); ok {
			all = append(all, n)
		}
	}
	s.home.Heard(name, c.GetHeader().GetStartedAt().AsTime(), all)
}

var networkStates = map[home.State]eyev1.NetworkCheckState{
	home.Own:      eyev1.NetworkCheckState_NETWORK_CHECK_STATE_OWN,
	home.Another:  eyev1.NetworkCheckState_NETWORK_CHECK_STATE_ANOTHER,
	home.NotKnown: eyev1.NetworkCheckState_NETWORK_CHECK_STATE_NOT_KNOWN,
}

// networkChecks says in the contract's terms whether the eye is in its networks.
func networkChecks(all []home.Check) (out []*eyev1.NetworkCheck) {
	for _, c := range all {
		n := &eyev1.NetworkCheck{NetworkId: c.ID, Interface: c.Interface, State: networkStates[c.State], MembersThere: uint32(c.Members)} //nolint:gosec // a few
		if !c.Since.IsZero() {
			n.Since = timestamppb.New(c.Since)
		}
		for _, g := range c.Gateways {
			n.Gateways = append(n.Gateways, &enrollv1.KnownNetwork_Neighbor{Ip: g.IP.AsSlice(), Mac: g.MAC[:]})
		}
		out = append(out, n)
	}
	return out
}
