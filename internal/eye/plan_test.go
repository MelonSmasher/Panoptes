package eye

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
)

func ipPrefix(s string) *envelopev1.IpPrefix {
	p := netip.MustParsePrefix(s)
	return &envelopev1.IpPrefix{NetworkIp: p.Addr().AsSlice(), Length: uint32(p.Bits())}
}

func attached(id, space, cidr, iface string) *enrollv1.Range {
	return &enrollv1.Range{RangeId: id, SiteId: "hq", AddressSpaceId: space, Prefix: ipPrefix(cidr),
		Reach: &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: iface}}}
}

func routed(id, space, cidr, anchor string) *enrollv1.Range {
	return &enrollv1.Range{RangeId: id, SiteId: "hq", AddressSpaceId: space, Prefix: ipPrefix(cidr),
		Reach: &enrollv1.Range_Routed{Routed: &enrollv1.RoutedRange{AnchorIp: netip.MustParseAddr(anchor).AsSlice()}}}
}

func every(m envelopev1.Method, d time.Duration) *enrollv1.Schedule {
	return &enrollv1.Schedule{Method: m, Interval: durationpb.New(d)}
}

func off(m envelopev1.Method) *enrollv1.Schedule { return &enrollv1.Schedule{Method: m, Off: true} }

// office is a host with two VLANs on its port, and a management interface.
func office() surroundings {
	return surroundings{
		VLANs: []string{"vlan30", "vlan40"}, Management: []string{"eno1"},
		Parents: map[string]string{"vlan30": "eno2", "vlan40": "eno2"},
		Egress:  map[netip.Addr]string{},
	}
}

// text describes the tasks and what's off, one in each line.
func (p plan) text() string {
	var b strings.Builder
	name := func(c collector) string {
		if c.method == 0 && c.protocol == 0 {
			return "ask on " + c.iface
		}
		if c.protocol != 0 {
			return enumName(c.protocol, "PASSIVE_PROTOCOL_") + " " + c.iface
		}
		return methodName(c.method) + " " + c.rng + c.iface
	}
	for _, t := range p.tasks {
		fmt.Fprintf(&b, "%s every %v\n", name(t.collector), t.every)
	}
	for _, c := range p.off {
		fmt.Fprintf(&b, "%s is off\n", name(c))
	}
	return b.String()
}

func (p plan) listens(iface string) (string, bool) {
	for _, i := range p.collect.Interfaces {
		if i.Name == iface {
			var names []string
			for _, protocol := range i.Listen {
				names = append(names, enumName(protocol, "PASSIVE_PROTOCOL_"))
			}
			return strings.Join(names, " "), true
		}
	}
	return "", false
}

func mustPlan(t *testing.T, cfg *enrollv1.EyeConfig, around surroundings) plan {
	t.Helper()
	p, err := makePlan(cfg, around)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAConfigWithoutSchedulesRunsOnTheDefaults(t *testing.T) {
	t.Parallel()
	around := office()
	around.Management = []string{"eno1", "eno2"}
	around.Egress[netip.MustParseAddr("10.1.0.1")] = "eno1"
	around.Central = []netip.Addr{netip.MustParseAddr("192.0.2.5")}
	p := mustPlan(t, &enrollv1.EyeConfig{Version: 4, Ranges: []*enrollv1.Range{
		attached("office", "home", "192.0.2.0/24", "vlan30"), routed("annex", "home", "10.1.0.0/24", "10.1.0.1"),
	}}, around)
	want := `ask on vlan30 every 15m0s
arp_sweep office every 30m0s
arp_refresh office every 5m0s
ip_sweep annex every 30m0s
ipv6_probe vlan30 every 30m0s
neighbor_table vlan30 every 5m0s
`
	if got := p.text(); got != want {
		t.Errorf("the plan is\n%s\nwant\n%s", got, want)
	}
	for _, task := range p.tasks {
		if want := map[bool]time.Duration{false: 24 * time.Hour}[task.asks()]; task.names != want {
			t.Errorf("%v: names are good for %v afterwards, want %v", task.collector, task.names, want)
		}
	}
	if len(p.problems)+len(p.failed) > 0 {
		t.Errorf("there are problems: %v, %v", p.problems, p.failed)
	}
	if got, _ := p.listens("vlan30"); got != "arp dhcp dhcpv6 mdns ssdp netbios ndp" {
		t.Errorf("on the VLAN, it listens for %s", got)
	}
	if got, _ := p.listens("eno2"); got != "lldp cdp" {
		t.Errorf("on the port below it, it listens for %s", got)
	}
	if want := []string{"eno1", "eno2", "vlan30"}; !slices.Equal(p.uses, want) {
		t.Errorf("it needs the guard for %v, want %v", p.uses, want)
	}
	if c := p.collect; c.Version != 4 || len(c.CentralServices) != 1 || c.CentralServices[0] != netip.MustParsePrefix("192.0.2.5/32") || len(c.Ranges[1].TCPPorts) != 6 {
		t.Errorf("the engine gets %+v", c)
	}
}

func TestSchedules(t *testing.T) {
	t.Parallel()
	a := attached("office", "home", "192.0.2.0/24", "vlan30")
	a.Schedules = []*enrollv1.Schedule{every(arpSweep, time.Hour), off(arpRefresh), off(reverseDNS)}
	a.PacketsPerSecond = 20
	a.ResolverIps = [][]byte{{192, 0, 2, 53}}
	r := routed("annex", "home", "10.1.0.0/24", "10.1.0.1")
	r.Schedules = []*enrollv1.Schedule{every(ipSweep, 0)} // which makes no sense
	r.GetRouted().NoTcp = true
	v6 := attached("six", "home", "2001:db8:3::/64", "vlan30")
	v6.Schedules = []*enrollv1.Schedule{every(reverseDNS, 6*time.Hour)}
	cfg := &enrollv1.EyeConfig{Version: 1, Ranges: []*enrollv1.Range{a, r, v6}, RoutedPacketsPerSecond: 50, Interfaces: []*enrollv1.Interface{{
		Name: "vlan30", AddressSpaceId: "home", Schedules: []*enrollv1.Schedule{every(neighborTable, time.Minute), off(ipv6Probe)},
		Listening: &enrollv1.Listening{
			Protocols:   []envelopev1.PassiveProtocol{envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP},
			AskInterval: durationpb.New(2 * time.Minute),
		},
	}}}
	p := mustPlan(t, cfg, office())
	want := `ask on vlan30 every 2m0s
arp_sweep office every 1h0m0s
ip_sweep annex every 30m0s
neighbor_table vlan30 every 1m0s
reverse_dns six every 5m0s
dhcp vlan30 is off
dhcpv6 vlan30 is off
ssdp vlan30 is off
netbios vlan30 is off
ndp vlan30 is off
lldp vlan30 is off
cdp vlan30 is off
arp_refresh office is off
ipv6_probe vlan30 is off
reverse_dns office is off
`
	if got := p.text(); got != want {
		t.Errorf("the plan is\n%s\nwant\n%s", got, want)
	}
	if len(p.problems) != 1 || p.problems[0].rng != "annex" || !strings.Contains(p.problems[0].message, "too short") {
		t.Errorf("the problems are %v", p.problems)
	}
	c := p.collect
	if got := c.Ranges[0]; got.Rate != 20 || !slices.Equal(got.Resolvers, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}) {
		t.Errorf("the attached range is %+v", got)
	}
	if c.RoutedRate != 50 || len(c.Ranges[1].TCPPorts) != 0 {
		t.Errorf("the routed one is %+v, at %d packets a second", c.Ranges[1], c.RoutedRate)
	}
	for _, r := range c.Ranges {
		if want := map[string]time.Duration{"annex": 24 * time.Hour, "six": 6 * time.Hour}[r.ID]; r.NamesGoodFor != want {
			t.Errorf("in %s, names are good for %v, want %v", r.ID, r.NamesGoodFor, want)
		}
	}
	for _, task := range p.tasks {
		if task.rng == "office" && task.names > 0 {
			t.Error("it looks up names in the range where that's off")
		}
	}

	cfg.Interfaces[0].Listening.Quiet = true
	p = mustPlan(t, cfg, office())
	if got := p.text(); strings.Contains(got, "ask on") {
		t.Errorf("a quiet interface has the plan\n%s", got)
	}
	// Its collectors have to know too: they ask by themselves for services that run out.
	if i := slices.IndexFunc(p.collect.Interfaces, func(i collect.Interface) bool { return i.Name == "vlan30" }); i < 0 || !p.collect.Interfaces[i].Quiet {
		t.Errorf("the collectors aren't told to be quiet: %+v", p.collect.Interfaces)
	}
	cfg.Interfaces[0].Listening = &enrollv1.Listening{}
	p = mustPlan(t, cfg, office())
	if got, ok := p.listens("vlan30"); got != "" || !ok || strings.Contains(p.text(), "ask on") {
		t.Errorf("an interface that listens for nothing listens for %q, with the plan\n%s", got, p.text())
	}
}

// The number of a range is taken for all that the eye does on its interface, so the parts that aren't about any
// range have to stay below it too.
func TestTheNumbersOfTheRangesHoldForTheInterface(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rates []uint32
		want  int
	}{
		"one range":                    {[]uint32{20}, 20},
		"several":                      {[]uint32{20, 35, 5}, 35},
		"one of them without a number": {[]uint32{20, 0}, 0},
		"none with a number":           {[]uint32{0, 0}, 0},
		"more than the usual":          {[]uint32{20, 5000}, collect.DefaultInterfaceRate},
	} {
		cfg := &enrollv1.EyeConfig{Version: 1, OrgId: "acme", EyeId: "east", SiteId: "hq"}
		for n, rate := range c.rates {
			r := attached(fmt.Sprintf("r%d", n), "home", fmt.Sprintf("192.0.2.%d/28", 16*n), "vlan30")
			r.PacketsPerSecond = rate
			cfg.Ranges = append(cfg.Ranges, r)
		}
		// Whatever goes through a router has a limit of its own.
		far := routed("far", "home", "198.51.100.0/24", "198.51.100.1")
		far.PacketsPerSecond = 77
		cfg.Ranges = append(cfg.Ranges, far)
		for _, i := range mustPlan(t, cfg, office()).collect.Interfaces {
			if i.Name == "vlan30" && i.Rate != c.want {
				t.Errorf("%s: the interface gets %d, want %d", name, i.Rate, c.want)
			}
		}
	}
}

func TestOneBadRangeDoesNotStopTheOthers(t *testing.T) {
	t.Parallel()
	around := office()
	around.Egress[netip.MustParseAddr("10.9.0.1")] = "wg0"
	badPrefix := attached("host bits", "home", "192.0.2.0/24", "vlan30")
	badPrefix.Prefix.NetworkIp[3] = 7
	cfg := &enrollv1.EyeConfig{Version: 1, Ranges: []*enrollv1.Range{
		attached("office", "home", "192.0.2.0/24", "vlan30"),
		attached("elsewhere", "home", "203.0.113.0/24", "eth7"),
		attached("other space", "dmz", "198.51.100.0/24", "vlan30"),
		attached("nowhere", "home", "198.51.100.0/24", ""),
		badPrefix,
		routed("internet", "home", "203.0.113.0/24", "203.0.113.1"),
		routed("tunnel", "home", "10.9.0.0/24", "10.9.0.1"),
		routed("two spaces", "dmz", "10.8.0.0/24", "10.8.0.1"),
		routed("annex", "home", "10.1.0.0/24", "10.1.0.1"),
		{RangeId: "new kind", AddressSpaceId: "home", Prefix: ipPrefix("198.51.100.0/24")},
		attached("office", "home", "198.51.100.0/24", "vlan40"), // the ID is taken
	}}
	p := mustPlan(t, cfg, around)
	var good []string
	for _, r := range p.collect.Ranges {
		good = append(good, r.ID)
	}
	// Of the two routed address spaces, the first one counts.
	if want := []string{"office", "two spaces"}; !slices.Equal(good, want) {
		t.Errorf("it collects from %v, want %v", good, want)
	}
	for id, want := range map[string]string{
		"elsewhere": "eth7 isn't guarded", "other space": "address space home", "nowhere": "no interface", "host bits": "isn't a network",
		"internet": "isn't declared as owned", "tunnel": "wg0 isn't guarded", "annex": "address space", "new kind": "upgraded", "office": "there twice",
	} {
		if !slices.ContainsFunc(p.problems, func(b problem) bool { return b.rng == id && strings.Contains(b.message, want) }) {
			t.Errorf("no problem of %q says %q: %v", id, want, p.problems)
		}
	}
	for _, c := range []collector{{method: arpSweep, rng: "elsewhere"}, {method: ipSweep, rng: "tunnel"}, {method: neighborTable, iface: "eth7"}, {protocol: cdp, iface: "eth7"}} {
		if p.failed[c] == "" {
			t.Errorf("%v isn't reported as failed", c)
		}
	}
	if slices.Contains(p.uses, "eth7") || slices.Contains(p.uses, "wg0") {
		t.Errorf("it uses %v", p.uses)
	}
}

// Only LLDP and CDP come in on the port that carries the VLANs. hostguard doesn't have to know
// it, as long as it knows a VLAN interface on it.
func TestThePortBelowAVLANIsOnlyListenedOn(t *testing.T) {
	t.Parallel()
	cfg := &enrollv1.EyeConfig{Version: 1, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "vlan30")}}
	p := mustPlan(t, cfg, office())
	if got, _ := p.listens("eno2"); got != "lldp cdp" {
		t.Errorf("on the port, it listens for %q", got)
	}
	for _, i := range p.collect.Interfaces {
		if i.Name == "eno2" && i.AddressSpaceID != "" {
			t.Errorf("the port has the address space %s, so more could be done there", i.AddressSpaceID)
		}
	}
	for _, task := range p.tasks {
		if task.iface == "eno2" {
			t.Errorf("it does something on the port: %v", task)
		}
	}
	if want := []string{"vlan30"}; !slices.Equal(p.uses, want) || len(p.problems)+len(p.failed)+len(p.deaf) > 0 {
		t.Errorf("it needs the guard for %v, and has the problems %v, %v, %v", p.uses, p.problems, p.failed, p.deaf)
	}

	// VLANs on a VLAN: the frames come in at the bottom.
	stacked := office()
	stacked.Parents = map[string]string{"vlan30": "outer7", "outer7": "eno2"}
	p = mustPlan(t, cfg, stacked)
	if got, _ := p.listens("eno2"); got != "lldp cdp" {
		t.Errorf("below stacked VLANs, it listens for %q", got)
	}
	if _, ok := p.listens("outer7"); ok {
		t.Error("it listens in the middle of stacked VLANs")
	}

	// A range on the port itself is another matter: that isn't guarded.
	cfg.Ranges = append(cfg.Ranges, attached("untagged", "home", "198.51.100.0/24", "eno2"))
	p = mustPlan(t, cfg, office())
	if got, _ := p.listens("eno2"); got != "lldp cdp" || p.failed[collector{method: arpSweep, rng: "untagged"}] == "" || p.failed[collector{protocol: lldp, iface: "eno2"}] != "" {
		t.Errorf("with a range there, it listens for %q, and %v failed", got, p.failed)
	}

	// The VLAN interface is the management interface, and hostguard has no other on that port.
	managed := surroundings{Management: []string{"vlan30"}, Parents: map[string]string{"vlan30": "eno2"}}
	p = mustPlan(t, &enrollv1.EyeConfig{Version: 1, Ranges: cfg.Ranges[:1]}, managed)
	if _, ok := p.listens("eno2"); ok || !strings.Contains(p.deaf[collector{protocol: cdp, iface: "eno2"}], "management_interfaces") {
		t.Errorf("it listens there: %v, and says %v", ok, p.deaf)
	}
}

func TestExclusionsAreNeverTooSmall(t *testing.T) {
	t.Parallel()
	cfg := &enrollv1.EyeConfig{Version: 1,
		Ranges: []*enrollv1.Range{attached("a", "home", "192.0.2.0/24", "vlan30"), attached("b", "dmz", "198.51.100.0/24", "vlan40")},
		Exclusions: []*enrollv1.Exclusion{
			{Prefix: ipPrefix("192.0.2.9/32")},
			{AddressSpaceId: proto.String("dmz"), Prefix: ipPrefix("198.51.100.128/25")},
			{AddressSpaceId: proto.String("unknown"), Prefix: ipPrefix("203.0.113.0/24")},
		},
	}
	p := mustPlan(t, cfg, office())
	if got := fmt.Sprint(p.collect.Exclude); got != "[192.0.2.9/32 203.0.113.0/24]" {
		t.Errorf("everywhere, it leaves out %s", got)
	}
	if a, b := fmt.Sprint(p.collect.Ranges[0].Exclude), fmt.Sprint(p.collect.Ranges[1].Exclude); a != "[]" || b != "[198.51.100.128/25]" {
		t.Errorf("in the ranges, it leaves out %s and %s", a, b)
	}

	// One that can't be read could be about anything, so nothing is collected.
	for _, bad := range []*envelopev1.IpPrefix{nil, {NetworkIp: []byte{192, 0, 2}, Length: 24}, {NetworkIp: []byte{192, 0, 2, 1}, Length: 24}, {NetworkIp: []byte{192, 0, 2, 0}, Length: 33}} {
		cfg.Exclusions = []*enrollv1.Exclusion{{Prefix: bad}}
		p, err := makePlan(cfg, office())
		if err == nil || len(p.tasks) > 0 || p.failed[collector{method: arpSweep, rng: "a"}] == "" {
			t.Errorf("with the exclusion %v: the plan is %+v, and the error %v", bad, p, err)
		}
	}
}

func TestAnEmptyConfigDoesNothing(t *testing.T) {
	t.Parallel()
	if p := mustPlan(t, &enrollv1.EyeConfig{Version: 1}, office()); len(p.tasks)+len(p.uses)+len(p.problems)+len(p.collect.Interfaces) > 0 {
		t.Errorf("the plan is %+v", p)
	}
}
