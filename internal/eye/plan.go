package eye

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

const (
	arpSweep      = envelopev1.Method_METHOD_ARP_SWEEP
	arpRefresh    = envelopev1.Method_METHOD_ARP_REFRESH
	ipSweep       = envelopev1.Method_METHOD_IP_SWEEP
	ipv6Probe     = envelopev1.Method_METHOD_IPV6_PROBE
	neighborTable = envelopev1.Method_METHOD_NEIGHBOR_TABLE
	reverseDNS    = envelopev1.Method_METHOD_REVERSE_DNS

	lldp = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP
	cdp  = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP
)

// defaultIntervals are for methods that the config has no schedule for. Ingest works out from
// the same ones how long a silence may last.
var defaultIntervals = map[envelopev1.Method]time.Duration{
	arpSweep:      30 * time.Minute,
	arpRefresh:    5 * time.Minute,
	ipSweep:       30 * time.Minute,
	ipv6Probe:     30 * time.Minute,
	neighborTable: 5 * time.Minute,
	reverseDNS:    24 * time.Hour,
}

const (
	// defaultAskInterval is how often the eye sends its light queries.
	defaultAskInterval = 15 * time.Minute
	// minInterval keeps a mistake in the config from keeping the eye busy with one job.
	minInterval = time.Second

	portDNS = 53
)

// surroundings are what the eye knows about its host, and what a plan has to fit.
type surroundings struct {
	// VLANs are the interfaces that the host's guard treats as VLANs.
	VLANs []string
	// Management are the interfaces that the host is managed through.
	Management []string
	// Parents are the ports that VLAN interfaces are on, by the interface's name.
	Parents map[string]string
	// Tags are the numbers of the VLANs on the wire, by the interface's name.
	Tags map[string]uint32
	// Egress is the interface that the host reaches an address through. An address it has no
	// route to isn't in it.
	Egress map[netip.Addr]string
	// Central are the addresses of the central services that the eye talks to.
	Central []netip.Addr
	// RoutersEveryMinute is about this eye, and not about its host. See Options.
	RoutersEveryMinute bool
}

// port returns the port that a VLAN interface is on, or "" for any other interface. If VLANs are
// stacked, it's the one at the bottom.
func (s surroundings) port(name string) string {
	port := ""
	for range 4 { // nobody stacks more
		below := s.Parents[name]
		if below == "" {
			break
		}
		name, port = below, below
	}
	return port
}

// guarded is whether the eye may collect on an interface.
func (s surroundings) guarded(name string) bool {
	return slices.Contains(s.VLANs, name) || slices.Contains(s.Management, name)
}

// collector names one thing that the eye does: a method on a range, an interface or an
// infrastructure device, or listening for a protocol on an interface.
type collector struct {
	method   envelopev1.Method
	protocol envelopev1.PassiveProtocol
	rng      string // one of these three is set
	iface    string
	device   string
}

func (c collector) job() collect.Job {
	return collect.Job{Method: c.method, Range: c.rng, Interface: c.iface}
}

func (c collector) compare(o collector) int {
	return cmp.Or(cmp.Compare(c.method, o.method), cmp.Compare(c.protocol, o.protocol),
		cmp.Compare(c.rng, o.rng), cmp.Compare(c.iface, o.iface), cmp.Compare(c.device, o.device))
}

// task is something to do again and again.
type task struct {
	collector // without a method, it asks on the interface
	every     time.Duration
	// names is how long a reverse DNS name is good for. The names of new addresses are looked up
	// after every run. Zero means that nobody wants any.
	names time.Duration
	// about is what it looks at. When that changes, the task runs again right away.
	about collect.Range
}

func (t task) asks() bool { return t.method == 0 }

// problem is something in the config that the eye can't do.
type problem struct{ rng, iface, device, message string }

// plan is a config, worked out for this host.
type plan struct {
	collect collect.Config
	tasks   []task
	snmp    snmp.Config
	single  snmp.SingleConfig
	asks    []asked
	tags    map[string]uint32
	off     []collector // what the config turns off
	// failed is what it can't do, with the reason.
	failed map[collector]string
	// deaf is where it doesn't listen because of how the host is set up, with the reason.
	// That's worth knowing, but nothing is broken.
	deaf     map[collector]string
	problems []problem
	// singleStopped maps approved single-device IDs left out of the plan to plain-words reasons without a trailing period.
	singleStopped map[string]string
	// waiting are the infrastructure devices whose credentials are on their way.
	waiting []string
	// unknown are those whose new login the eye doesn't know how to use, while they go on with the old one.
	unknown map[string]bool
	// uses are the interfaces that it needs the guard for.
	uses []string
}

// does is what a plan has the eye collect, without what's different in every one.
func (p *plan) does() plan {
	only := plan{collect: p.collect, tasks: p.tasks, snmp: p.snmp}
	only.collect.Version, only.snmp.Version = 0, 0
	return only
}

// A planner is in the middle of making a plan.
type planner struct {
	plan
	around     surroundings
	interfaces map[string]*enrollv1.Interface
	// ranges are the config's, and named the interfaces in it.
	ranges []*enrollv1.Range
	named  interfaces
}

// makePlan works out what a config means on this host. What's wrong with one range or
// interface is noted in the plan, and the rest is still done. If there's an error, nothing may
// be collected under this config, and the plan only says what isn't done because of that.
func makePlan(cfg *enrollv1.EyeConfig, around surroundings) (plan, error) {
	p := &planner{around: around, interfaces: map[string]*enrollv1.Interface{}, ranges: cfg.GetRanges(), named: interfacesOf(cfg)}
	p.failed, p.deaf = map[collector]string{}, map[collector]string{}
	p.collect.Version, p.snmp.Version, p.single.Version, p.tags = cfg.GetVersion(), cfg.GetVersion(), cfg.GetVersion(), around.Tags
	p.collect.RoutedRate = int(cfg.GetRoutedPacketsPerSecond())
	for _, a := range around.Central {
		p.collect.CentralServices = append(p.collect.CentralServices, netip.PrefixFrom(a, a.BitLen()))
	}
	for _, own := range cfg.GetOwnedSpace() {
		if prefix, ok := prefixOf(own); ok {
			p.collect.OwnedSpace = append(p.collect.OwnedSpace, prefix)
		} else {
			p.bad("", "", "the owned address space %v isn't a network", own)
		}
	}
	for _, i := range cfg.GetInterfaces() {
		if _, dup := p.interfaces[i.GetName()]; dup || i.GetName() == "" {
			p.bad("", i.GetName(), "the interface is in the config twice, or has no name; the first entry counts")
			continue
		}
		p.interfaces[i.GetName()] = i
	}
	for _, r := range cfg.GetRanges() {
		p.addRange(r)
	}
	for _, i := range cfg.GetInterfaces() {
		// Usually there's a range on it, which has been through this already.
		if !slices.ContainsFunc(p.problems, func(b problem) bool { return b.iface == i.GetName() }) {
			if err := p.useInterface(i.GetName(), i.GetAddressSpaceId()); err != nil {
				p.bad("", i.GetName(), "%v", err)
			}
		}
	}
	if err := p.exclude(cfg.GetExclusions()); err != nil {
		refused := plan{failed: map[collector]string{}}
		for _, r := range cfg.GetRanges() {
			for _, method := range methodsOf(r) {
				refused.failed[collector{method: method, rng: r.GetRangeId()}] = err.Error()
			}
		}
		for _, d := range cfg.GetInfrastructureDevices() {
			refused.failed[collector{method: snmpSystem, device: d.GetInfrastructureDeviceId()}] = err.Error()
		}
		return refused, err
	}
	for _, d := range cfg.GetInfrastructureDevices() {
		p.addDevice(d, cfg.GetExclusions())
		if around.RoutersEveryMinute {
			p.scannedNear(d)
		}
	}
	for _, d := range cfg.GetSingleDevices() {
		p.addSingleDevice(d, cfg.GetExclusions())
	}
	for _, d := range cfg.GetEngineDiscoveries() {
		p.addDiscovery(d, cfg.GetRanges(), cfg.GetExclusions())
	}
	for i := range p.collect.Interfaces {
		p.planInterface(&p.collect.Interfaces[i])
	}
	p.listenOnPorts()
	// The engine stops everything when one of these loses its guard. A port that's only listened
	// on goes by its VLAN interfaces, which are here too.
	for _, i := range p.collect.Interfaces {
		if i.AddressSpaceID != "" || around.guarded(i.Name) {
			p.uses = append(p.uses, i.Name)
		}
	}
	for _, r := range p.collect.Ranges {
		if egress := around.Egress[r.Anchor]; r.Interface == "" && egress != "" {
			p.uses = append(p.uses, egress)
		}
	}
	slices.Sort(p.uses)
	p.uses = slices.Compact(p.uses)
	slices.SortFunc(p.tasks, func(a, b task) int { return a.compare(b.collector) })
	slices.SortFunc(p.off, collector.compare)
	return p.plan, nil
}

func (p *planner) bad(rng, iface, format string, args ...any) {
	p.problems = append(p.problems, problem{rng: rng, iface: iface, message: fmt.Sprintf(format, args...)})
}

func notGuarded(name string) error {
	return fmt.Errorf("interface %s isn't guarded: it's neither a VLAN interface in hostguard's configuration nor a management interface", name)
}

// useInterface puts an interface in the plan, if it may be there.
func (p *planner) useInterface(name, addressSpaceID string) error {
	if i := slices.IndexFunc(p.collect.Interfaces, func(i collect.Interface) bool { return i.Name == name }); i >= 0 {
		if have := p.collect.Interfaces[i].AddressSpaceID; have != addressSpaceID {
			return fmt.Errorf("interface %s is in the address space %s, so it can't be in %q too", name, have, addressSpaceID)
		}
		return nil
	}
	switch {
	case addressSpaceID == "":
		return fmt.Errorf("interface %s has no address space", name)
	case !p.around.guarded(name):
		err := notGuarded(name)
		p.failed[collector{method: ipv6Probe, iface: name}] = err.Error()
		p.failed[collector{method: neighborTable, iface: name}] = err.Error()
		for _, protocol := range everyProtocol() {
			p.failed[collector{protocol: protocol, iface: name}] = err.Error()
		}
		return err
	}
	p.collect.Interfaces = append(p.collect.Interfaces, collect.Interface{Name: name, AddressSpaceID: addressSpaceID})
	return nil
}

// everyProtocol returns what the eye can listen for.
func everyProtocol() []envelopev1.PassiveProtocol {
	var all []envelopev1.PassiveProtocol
	for n := range envelopev1.PassiveProtocol_name {
		if n != 0 {
			all = append(all, envelopev1.PassiveProtocol(n))
		}
	}
	slices.Sort(all)
	return all
}

// methodsOf returns what looks for hosts in a range.
func methodsOf(r *enrollv1.Range) []envelopev1.Method {
	switch {
	case r.GetAttached() != nil && len(r.GetPrefix().GetNetworkIp()) == 4: // nobody can sweep an IPv6 network
		return []envelopev1.Method{arpSweep, arpRefresh}
	case r.GetRouted() != nil:
		return []envelopev1.Method{ipSweep}
	}
	return nil
}

func (p *planner) addRange(r *enrollv1.Range) {
	id, methods := r.GetRangeId(), methodsOf(r)
	out := collect.Range{ID: id, AddressSpaceID: r.GetAddressSpaceId(), Rate: int(r.GetPacketsPerSecond())}
	// leave notes that the eye can't look at the range at all.
	leave := func(iface, format string, args ...any) {
		p.bad(id, iface, format, args...)
		for _, method := range methods {
			p.failed[collector{method: method, rng: id}] = p.problems[len(p.problems)-1].message
		}
	}
	var ok bool
	if out.Prefix, ok = prefixOf(r.GetPrefix()); !ok {
		leave("", "%v isn't a network", r.GetPrefix())
		return
	}
	for _, b := range r.GetResolverIps() {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			p.bad(id, "", "%x isn't the address of a DNS server", b)
			continue
		}
		out.Resolvers = append(out.Resolvers, netip.AddrPortFrom(a.Unmap(), portDNS))
	}
	switch reach := r.GetReach().(type) {
	case *enrollv1.Range_Attached:
		out.Interface = reach.Attached.GetInterface()
		if out.Interface == "" {
			leave("", "the range is attached, and has no interface")
			return
		}
		if err := p.useInterface(out.Interface, out.AddressSpaceID); err != nil {
			leave(out.Interface, "%v", err)
			return
		}
	case *enrollv1.Range_Routed:
		out.Anchor, _ = netip.AddrFromSlice(reach.Routed.GetAnchorIp())
		// Without a route, the engine says so after each run. It may only be down for now.
		if egress := p.around.Egress[out.Anchor]; egress != "" && !p.around.guarded(egress) {
			leave(egress, "the range is reached through another interface: %v", notGuarded(egress))
			return
		}
		switch ports := reach.Routed.GetTcpPorts(); {
		case reach.Routed.GetNoTcp():
		case len(ports) == 0:
			out.TCPPorts = collect.DefaultTCPPorts()
		default:
			for _, port := range ports {
				if port == 0 || port > 65535 {
					p.bad(id, "", "%d isn't a TCP port", port)
					continue
				}
				out.TCPPorts = append(out.TCPPorts, uint16(port)) //nolint:gosec // it fits
			}
		}
	default:
		leave("", "the eye doesn't know how to reach this kind of range; it may have to be upgraded")
		return
	}
	p.collect.Ranges = append(p.collect.Ranges, out)
	if err := p.collect.Validate(); err != nil {
		p.collect.Ranges = p.collect.Ranges[:len(p.collect.Ranges)-1]
		leave(out.Interface, "%v", err)
		return
	}
	about := collect.Range{
		ID: id, AddressSpaceID: out.AddressSpaceID, Prefix: out.Prefix, Interface: out.Interface, Anchor: out.Anchor, TCPPorts: out.TCPPorts,
	}
	p.collect.Ranges[len(p.collect.Ranges)-1].NamesGoodFor = p.schedule(r.GetSchedules(), collector{rng: id}, about, methods)
}

// schedule adds the tasks for a range or an interface. It returns how long names are good for
// there, or zero if they aren't looked up.
func (p *planner) schedule(schedules []*enrollv1.Schedule, on collector, about collect.Range, methods []envelopev1.Method) time.Duration {
	lookup := on
	lookup.method = reverseDNS
	names, lookups := p.interval(schedules, lookup)
	if !lookups {
		names = 0
		p.off = append(p.off, lookup)
	}
	for _, method := range methods {
		c := on
		c.method = method
		if every, on := p.interval(schedules, c); on {
			p.tasks = append(p.tasks, task{collector: c, every: every, names: names, about: about})
		} else {
			p.off = append(p.off, c)
		}
	}
	// What nothing else looks at still has names, of hosts that are only heard.
	if lookups && !slices.ContainsFunc(p.tasks, func(t task) bool { return t.rng == on.rng && t.iface == on.iface }) {
		p.tasks = append(p.tasks, task{collector: lookup, every: defaultIntervals[neighborTable], names: names, about: about})
	}
	return names
}

// interval returns how often to run a method, or false if it's off.
func (p *planner) interval(schedules []*enrollv1.Schedule, c collector) (time.Duration, bool) {
	i := slices.IndexFunc(schedules, func(s *enrollv1.Schedule) bool { return s.GetMethod() == c.method })
	if i < 0 {
		return defaultIntervals[c.method], true
	}
	return p.duration(schedules[i].GetInterval(), defaultIntervals[c.method], c), !schedules[i].GetOff()
}

func (p *planner) duration(d *durationpb.Duration, otherwise time.Duration, c collector) time.Duration {
	switch {
	case d == nil:
		return otherwise
	case d.CheckValid() != nil || d.AsDuration() < minInterval:
		p.bad(c.rng, c.iface, "%v is too short an interval, so it's every %v", d.AsDuration(), otherwise)
		return otherwise
	}
	return d.AsDuration()
}

// exclude puts in what must never be touched.
func (p *planner) exclude(exclusions []*enrollv1.Exclusion) error {
	for _, x := range exclusions {
		prefix, ok := prefixOf(x.GetPrefix())
		if !ok {
			// Without it, the eye could touch what it was told not to.
			return fmt.Errorf("the exclusion %v isn't a network", x.GetPrefix())
		}
		found := false
		if x.AddressSpaceId != nil {
			for i := range p.collect.Ranges {
				if r := &p.collect.Ranges[i]; r.AddressSpaceID == x.GetAddressSpaceId() {
					r.Exclude = append(r.Exclude, prefix)
					found = true
				}
			}
		}
		// The engine only knows exclusions of a range or of everything. Leaving out too much is
		// the better mistake.
		if !found {
			p.collect.Exclude = append(p.collect.Exclude, prefix)
		}
	}
	return nil
}

// rateOn returns the most packets a second for an interface, or zero for the engine's own limit. People only
// set a number for each range, and take it for all that the eye does there. But much of that isn't about a
// range: questions to everybody, IPv6, and lookups. So once every range on the interface has a number, the
// largest one is for all of it.
func (p *planner) rateOn(iface string) int {
	rate := 0
	for _, r := range p.collect.Ranges {
		if r.Interface != iface {
			continue
		}
		if r.Rate == 0 {
			return 0
		}
		rate = max(rate, r.Rate)
	}
	return min(rate, collect.DefaultInterfaceRate)
}

// planInterface adds what happens on an interface as a whole.
func (p *planner) planInterface(i *collect.Interface) {
	entry := p.interfaces[i.Name]
	i.Rate = p.rateOn(i.Name)
	on := collector{iface: i.Name}
	about := collect.Range{AddressSpaceID: i.AddressSpaceID}
	i.NamesGoodFor = p.schedule(entry.GetSchedules(), on, about, []envelopev1.Method{ipv6Probe, neighborTable})

	listening := entry.GetListening()
	for _, protocol := range everyProtocol() {
		if listening == nil || slices.Contains(listening.GetProtocols(), protocol) {
			i.Listen = append(i.Listen, protocol)
		} else {
			p.off = append(p.off, collector{protocol: protocol, iface: i.Name})
		}
	}
	asks := slices.ContainsFunc(i.Listen, func(protocol envelopev1.PassiveProtocol) bool {
		return protocol == envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS ||
			protocol == envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP ||
			protocol == envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS
	})
	if i.Quiet = listening.GetQuiet(); asks && !i.Quiet {
		p.tasks = append(p.tasks, task{collector: on, every: p.duration(listening.GetAskInterval(), defaultAskInterval, on)})
	}
}

// listenOnPorts moves LLDP and CDP from VLAN interfaces to the ports below them. Those frames
// have no VLAN tag, so a VLAN interface never sees any.
//
// The port of a VLAN interface that hostguard lists needs no entry of its own there. The eye
// only listens on it, for these two protocols and nothing else. The engine holds it to that: an
// interface without an address space takes no other protocol, and nothing is ever sent on it.
func (p *planner) listenOnPorts() {
	ports := map[string][]envelopev1.PassiveProtocol{}
	below := map[string]bool{} // the ports of VLAN interfaces that hostguard lists
	for i := range p.collect.Interfaces {
		vlan := &p.collect.Interfaces[i]
		port := p.around.port(vlan.Name)
		if port == "" {
			continue
		}
		below[port] = below[port] || slices.Contains(p.around.VLANs, vlan.Name)
		vlan.Listen = slices.DeleteFunc(vlan.Listen, func(protocol envelopev1.PassiveProtocol) bool {
			if protocol != lldp && protocol != cdp {
				return false
			}
			ports[port] = append(ports[port], protocol)
			return true
		})
	}
	for port, protocols := range ports {
		slices.Sort(protocols)
		protocols = slices.Compact(protocols)
		i := slices.IndexFunc(p.collect.Interfaces, func(i collect.Interface) bool { return i.Name == port })
		switch {
		case i >= 0:
			listen := append(p.collect.Interfaces[i].Listen, protocols...)
			slices.Sort(listen)
			p.collect.Interfaces[i].Listen = slices.Compact(listen)
		case below[port] || p.around.guarded(port):
			p.collect.Interfaces = append(p.collect.Interfaces, collect.Interface{Name: port, Listen: protocols})
			for _, protocol := range protocols {
				// A range on the port itself may have been refused, but this is something else.
				delete(p.failed, collector{protocol: protocol, iface: port})
			}
		default:
			// The VLAN interface is one that the host is managed through.
			for _, protocol := range protocols {
				p.deaf[collector{protocol: protocol, iface: port}] = fmt.Sprintf("the eye doesn't listen on %s, because hostguard lists neither that port nor a VLAN interface on it; to have it listen there, add %s to management_interfaces in hostguard's configuration", port, port)
			}
		}
	}
	slices.SortStableFunc(p.collect.Interfaces, func(a, b collect.Interface) int { return cmp.Compare(a.Name, b.Name) })
}

// prefixOf decodes a network. Its host bits have to be zero.
func prefixOf(p *envelopev1.IpPrefix) (netip.Prefix, bool) {
	a, ok := netip.AddrFromSlice(p.GetNetworkIp())
	if !ok || a.Is4In6() || int64(p.GetLength()) > int64(a.BitLen()) {
		return netip.Prefix{}, false
	}
	prefix := netip.PrefixFrom(a, int(p.GetLength())) //nolint:gosec // at most 128
	return prefix, prefix.Masked() == prefix
}
