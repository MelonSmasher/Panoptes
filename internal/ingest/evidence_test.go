package ingest

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

// nobody has any address.
type nobody struct{}

func (nobody) DeviceAt(identity.AddrKey, time.Time) *identity.Device { return nil }

// somebody has these addresses.
type somebody map[string]identity.DeviceID

func (s somebody) DeviceAt(k identity.AddrKey, _ time.Time) *identity.Device {
	if id, ok := s[k.IP.String()]; ok {
		return &identity.Device{ID: id}
	}
	return nil
}

// theNetwork is the one the contracts' examples come from: an attached and a routed range.
func theNetwork() *network {
	return &network{
		eyes: map[string]eyeRow{"eye-1": {ID: "eye-1", Site: "site-example", Routed: "as-example"}},
		ranges: []rangeRow{
			{ID: "range-annex", Site: "annex", Space: "as-example", Eye: "eye-1", Prefix: netip.MustParsePrefix("198.51.100.0/24")},
			{ID: "range-office", Site: "office", Space: "as-example", Eye: "eye-1", Attached: true, Interface: "vlan30", Prefix: netip.MustParsePrefix("192.0.2.0/24")},
		},
	}
}

func opened(t *testing.T, env *envelopev1.Envelope) *message {
	t.Helper()
	m, err := open(subjectOf(env), arrival, encode(t, env))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// read returns the evidence in an example.
func read(t *testing.T, name string, change func(*envelopev1.Envelope), proxies ...place) *evidence {
	t.Helper()
	env := example(t, name)
	if change != nil {
		change(env)
	}
	m := opened(t, env)
	e := newEvidence(m.org, arrival, theNetwork(), &Config{}, map[place]bool{})
	for _, p := range proxies {
		e.proxies[p] = true
	}
	if m.passive != nil {
		e.addEvent(m, false)
		for _, a := range e.askers { // as if they were known
			e.addClient(a.heard, a.message)
		}
		e.believe()
		return e
	}
	r := newRun(m.origin, m.configVersion, m.received, m.snapshot)
	if tr := r.header.GetTarget().GetRange(); tr != nil {
		prefix, _ := prefixOf(tr.GetPrefix())
		i := slices.IndexFunc(e.net.ranges, func(x rangeRow) bool { return x.Prefix.Overlaps(prefix) })
		if i < 0 {
			t.Fatalf("%s is about %s, which isn't in the test's network", name, prefix)
		}
		r.rng = e.net.ranges[i]
	}
	e.addRun(r, false)
	return e
}

// believe takes in what others say about DHCP clients, as if nobody else had the addresses, and the
// clients weren't known otherwise.
func (e *evidence) believe() {
	e.batch.Observations, e.grants = append(e.batch.Observations, e.grants...), nil
	for _, c := range e.chassis {
		c.srcMAC = c.chassis
		e.present(c.heard, identity.MethodLLDP)
	}
	e.chassis = nil
	e.settleHearsay()
}

// told lists the observations: the MAC, the address if there is one, and the method.
func told(e *evidence) []string {
	var list []string
	for _, o := range e.batch.Observations {
		s := []string{}
		if !o.MAC.IsZero() {
			s = append(s, o.MAC.String())
		}
		if o.IP.IsValid() {
			s = append(s, o.IP.String())
		}
		list = append(list, strings.Join(append(s, string(o.Method)), " "))
	}
	return list
}

// Which addresses a packet shows in use has to agree with what the contracts say about it:
// see TestEventsTellUseFromIntent there.
func TestEvidenceFromEvents(t *testing.T) {
	t.Parallel()
	for name, want := range map[string][]string{
		"passive/arp_request.json":                     {"02:00:5e:00:00:0a 192.0.2.10 arp"},
		"passive/arp_announcement.json":                {"02:00:5e:00:00:0a 192.0.2.10 arp"},
		"passive/arp_probe.json":                       {"02:00:5e:00:00:0e 0.0.0.0 arp"}, // which the engine doesn't take for an address
		"passive/ndp_router_advertisement.json":        {"02:00:5e:00:01:01 nd"},
		"passive/ndp_neighbor_solicitation.json":       {"02:00:5e:00:00:0a 2001:db8:0:30::a nd"},
		"passive/ndp_duplicate_address_detection.json": {"02:00:5e:00:00:0a nd"},
		"passive/ndp_neighbor_advertisement.json":      {"02:00:5e:00:01:01 2001:db8:0:30::1 nd"},
		"passive/dhcp_release.json":                    {"02:00:5e:00:00:0a dhcp"},
		"passive/dhcp_rebind.json":                     {"02:00:5e:00:00:0a dhcp", "02:00:5e:00:00:0a 192.0.2.10 dhcp"},
		"passive/dhcpv6_renew.json":                    {"02:00:5e:00:00:0a dhcpv6", "02:00:5e:00:00:0a 2001:db8:0:30::10a dhcpv6"},
	} {
		if got := told(read(t, name, nil)); !slices.Equal(got, want) {
			t.Errorf("%s says %q, want %q", name, got, want)
		}
	}
	// The client in a relayed ACK has the address. The relay or server that sent it is only there.
	ack := told(read(t, "passive/dhcp_ack_relayed.json", nil))
	if len(ack) != 2 || ack[1] != "02:00:5e:00:00:0b 192.0.2.11 dhcp" {
		t.Errorf("a relayed ACK says %q", ack)
	}
	for _, name := range []string{"passive/dhcpv6_renew_relayed.json", "passive/dhcpv6_reply_relayed.json", "passive/dhcpv6_request.json"} {
		for _, s := range told(read(t, name, nil)) {
			if strings.Contains(s, "2001:db8") {
				t.Errorf("%s shows an address in use: %s", name, s)
			}
		}
	}
}

// Wireless controllers and proxies answer for others. The sender of such a packet is there,
// but nobody else has to be.
func TestEvidenceFromThoseWhoSpeakForOthers(t *testing.T) {
	t.Parallel()
	other := []byte{2, 0, 0x5e, 0, 0, 0x77}
	fromOther := func(e *envelopev1.Envelope) { e.GetPassive().Source.Mac = other }
	if got := told(read(t, "passive/arp_announcement.json", fromOther)); !slices.Equal(got, []string{"02:00:5e:00:00:77 arp"}) {
		t.Errorf("ARP for someone else says %q", got)
	}
	if got := told(read(t, "passive/ndp_neighbor_advertisement.json", fromOther)); !slices.Equal(got, []string{"02:00:5e:00:00:77 nd"}) {
		t.Errorf("an advertisement for someone else says %q", got)
	}
	// Routers send their virtual MAC from their own.
	virtual := func(e *envelopev1.Envelope) { e.GetPassive().GetArp().SenderMac = []byte{0, 0, 0x5e, 0, 1, 7} }
	if got := told(read(t, "passive/arp_announcement.json", virtual)); !slices.Equal(got, []string{"00:00:5e:00:01:07 192.0.2.10 arp"}) {
		t.Errorf("a virtual gateway's announcement says %q", got)
	}

	proxy := place{"as-example", identity.MAC{2, 0, 0x5e, 0, 0, 0x0a}}
	reply := func(e *envelopev1.Envelope) {
		e.GetPassive().GetArp().Operation = envelopev1.ArpOperation_ARP_OPERATION_REPLY
	}
	if got := told(read(t, "passive/arp_announcement.json", reply, proxy)); !slices.Equal(got, []string{"02:00:5e:00:00:0a arp"}) {
		t.Errorf("a proxy's reply says %q", got)
	}
	if got := told(read(t, "passive/arp_request.json", nil, proxy)); !slices.Equal(got, []string{"02:00:5e:00:00:0a 192.0.2.10 arp"}) {
		t.Errorf("a proxy's own request says %q", got)
	}
	for _, o := range read(t, "snapshots/arp_sweep_chunk_0.json", nil, proxy).batch.Observations {
		if o.MAC == proxy.mac && o.IP.IsValid() {
			t.Errorf("a proxy's reply to a sweep shows %s in use", o.IP)
		}
	}
}

func TestEvidenceFromSnapshots(t *testing.T) {
	t.Parallel()
	e := read(t, "snapshots/arp_sweep_empty.json", nil)
	if len(e.batch.Observations) != 0 || len(e.batch.Sweeps) != 1 {
		t.Errorf("a sweep that found nothing gives %d observations and %d sweeps", len(e.batch.Observations), len(e.batch.Sweeps))
	}
	e = read(t, "snapshots/arp_sweep_empty.json", func(e *envelopev1.Envelope) { e.GetSnapshot().Header.Complete = false })
	if len(e.batch.Sweeps) != 0 {
		t.Error("a sweep that was cut short counts as one")
	}

	// A pair that didn't answer isn't evidence of anything here.
	env := example(t, "snapshots/arp_refresh.json")
	answered := 0
	for _, r := range env.GetSnapshot().GetArpRefresh().GetRows() {
		if r.GetRepliedAt() != nil {
			answered++
		}
	}
	if got := len(read(t, "snapshots/arp_refresh.json", nil).batch.Observations); got != answered || answered == 0 {
		t.Errorf("a refresh with %d answers gives %d observations", answered, got)
	}

	// While something answers for the whole range, only ICMP shows a host.
	blanket := func(on bool) []string {
		return told(read(t, "snapshots/ip_sweep.json", func(e *envelopev1.Envelope) {
			e.GetSnapshot().Header.IpSweepRun.BlanketResponder = on
			rows := e.GetSnapshot().GetIpSweep()
			rows.Rows = rows.Rows[:1]
			for i, answer := range []envelopev1.IpSweepAnswer{2, 3, 4} {
				rows.Rows = append(rows.Rows, &envelopev1.IpSweepRow{Ip: []byte{198, 51, 100, byte(100 + i)}, Answer: answer, AnsweredAt: rows.Rows[0].AnsweredAt})
			}
			rows.Rows[0].Answer, rows.Rows[0].TcpPort = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY, nil
		}))
	}
	if all, some := blanket(false), blanket(true); len(all) != 4 || len(some) != 1 || some[0] != all[0] {
		t.Errorf("the answers are %q, and %q from a range with a blanket responder", all, some)
	}
	for _, o := range read(t, "snapshots/ip_sweep.json", nil).batch.Observations {
		if !o.NoBindingSource || o.Site != "annex" || !o.MAC.IsZero() {
			t.Errorf("an answer from the routed range is %+v", o)
		}
	}

	// Anyone can write anything into an ARP reply.
	e = read(t, "snapshots/arp_sweep_chunk_0.json", func(e *envelopev1.Envelope) {
		e.GetSnapshot().GetArpSweep().Rows = e.GetSnapshot().GetArpSweep().Rows[:1]
		e.GetSnapshot().GetArpSweep().Rows[0].Ip = []byte{203, 0, 113, 9}
	})
	if len(e.batch.Observations) != 0 || e.ignored["outside_range"] != 1 {
		t.Errorf("a reply for an address outside the range gives %q", told(e))
	}

	// What the kernel never confirmed, and what someone typed in, isn't evidence.
	for _, o := range read(t, "snapshots/neighbor_table.json", nil).batch.Observations {
		if o.ObservedAt.IsZero() || o.MAC.IsZero() || o.Space != "as-example" || o.Link != "eye-1/vlan30" {
			t.Errorf("a neighbor is %+v", o)
		}
	}
}

func TestEvidenceFromReverseDNS(t *testing.T) {
	t.Parallel()
	lookup := func(ip string, eye string) int {
		e := newEvidence("org-example", arrival, theNetwork(), &Config{}, nil)
		e.net.exclusions = []exclusionRow{{Prefix: netip.MustParsePrefix("192.0.2.99/32")}}
		e.net.eyes["eye-2"] = eyeRow{ID: "eye-2", Site: "site-example", Routed: "as-example"}
		c := example(t, "snapshots/reverse_dns_interface.json").GetSnapshot()
		c.GetReverseDns().Rows = c.GetReverseDns().Rows[:1]
		c.GetReverseDns().Rows[0].Ip = netip.MustParseAddr(ip).AsSlice()
		e.addRun(newRun(origin{"org-example", "site-example", eye}, 0, arrival, c), false)
		return len(e.batch.Lookups)
	}
	for _, c := range []struct {
		what, ip, eye string
		want          int
	}{
		{"an address in the eye's own range", "192.0.2.10", "eye-1", 1},
		{"an address in another eye's range", "192.0.2.10", "eye-2", 0},
		{"an address in no range", "2001:db8:0:30::a", "eye-2", 1},
		{"an address nobody may touch", "192.0.2.99", "eye-1", 0},
	} {
		if got := lookup(c.ip, c.eye); got != c.want {
			t.Errorf("%s: %d lookups count, want %d", c.what, got, c.want)
		}
	}
	for _, l := range read(t, "snapshots/reverse_dns.json", nil).batch.Lookups {
		if (l.Outcome == identity.LookupNames) != (len(l.Names) > 0) || l.Reporter != "eye-1" {
			t.Errorf("a lookup is %+v", l)
		}
	}
}

func TestDHCPDetails(t *testing.T) {
	t.Parallel()
	e := read(t, "passive/dhcp_request.json", nil)
	d := example(t, "passive/dhcp_request.json").GetPassive().GetDhcp()
	if len(e.clients) != 1 || e.clients[0].vendorClass != d.GetVendorClass() || e.clients[0].fingerprint == "" {
		t.Errorf("the client is %+v", e.clients)
	}
	if len(e.batch.Names) != 1 || e.batch.Names[0].Source != identity.NameDHCP || e.batch.Names[0].Name != d.GetHostname() {
		t.Errorf("the names are %+v", e.batch.Names)
	}
	if len(e.servers) != 1 || e.servers[0].id() != ipOf(d.GetServerIp()).String() {
		t.Errorf("the servers are %+v, want the one that the client took the offer of", e.servers)
	}
	// A relayed answer comes from the relay's MAC, but the server is still the server.
	if s := read(t, "passive/dhcp_ack_relayed.json", nil).servers; len(s) != 1 {
		t.Errorf("a relayed answer names the servers %+v", s)
	}
	if s := read(t, "passive/dhcpv6_reply_relayed.json", nil).servers; len(s) != 1 || len(s[0].duid) == 0 {
		t.Errorf("a DHCPv6 reply names the servers %+v", s)
	}
}

func TestEventsOutsideAnyAddressSpace(t *testing.T) {
	t.Parallel()
	e := read(t, "passive/lldp.json", func(e *envelopev1.Envelope) { e.GetPassive().Interface.AddressSpaceId = nil })
	if len(e.batch.Observations) != 0 || e.ignored["no_address_space"] != 1 {
		t.Errorf("LLDP on a physical port says %q", told(e))
	}
}

func TestAnnouncedServices(t *testing.T) {
	t.Parallel()
	describe := func(e *evidence, who holders) (found []string) {
		for i := range e.services {
			if m := e.services[i].mdns.GetMessage(); m != nil {
				e.services[i].instances = mdns.Assemble(mdns.Claims(m))
			}
		}
		for _, s := range e.announced(who) {
			found = append(found, fmt.Sprintf("%s %s %s/%d %s at %s", s.device, s.protocol, s.transport, s.port, s.fields["name"]+s.fields["nt"], s.ip))
		}
		return found
	}
	at := func(ip string) somebody { return somebody{ip: "printer"} }

	found := describe(read(t, "passive/mdns_response.json", nil), at("192.0.2.30"))
	if want := []string{"printer mdns tcp/631 Front Desk at 192.0.2.30"}; !slices.Equal(found, want) {
		t.Errorf("an mDNS response announces %q, want %q", found, want)
	}
	// Whoever sent it, it belongs to the address inside.
	relayed := func(e *envelopev1.Envelope) {
		e.GetPassive().Source.Ip, e.GetPassive().Source.Mac = []byte{192, 0, 2, 1}, []byte{2, 0, 0x5e, 0, 0, 0x77}
	}
	if again := describe(read(t, "passive/mdns_response.json", relayed), somebody{"192.0.2.30": "printer", "192.0.2.1": "router"}); !slices.Equal(again, found) {
		t.Errorf("relayed, it announces %q", again)
	}
	if found := describe(read(t, "passive/mdns_response.json", relayed), at("192.0.2.1")); len(found) != 0 {
		t.Errorf("a service of nobody known went to the relay: %q", found)
	}

	loc, ok := ssdp.Addr(example(t, "passive/ssdp_alive.json").GetPassive().GetSsdp())
	if !ok {
		t.Fatal("the example has no address in its location")
	}
	found = describe(read(t, "passive/ssdp_alive.json", nil), at(loc.String()))
	if len(found) != 1 || !strings.HasPrefix(found[0], "printer upnp udp/1900") {
		t.Errorf("an SSDP announcement announces %q", found)
	}
	for _, name := range []string{"passive/ssdp_byebye.json", "passive/mdns_goodbye.json", "passive/mdns_query.json"} {
		if found := describe(read(t, name, nil), at("192.0.2.30")); len(found) != 0 {
			t.Errorf("%s announces %q", name, found)
		}
	}
}

func TestMergeKeepsTheNewestOfEachField(t *testing.T) {
	t.Parallel()
	old := service{protocol: "netbios", first: arrival, last: arrival, expires: arrival.Add(time.Hour), fields: map[string]string{"name": "OLD", "workgroup": "GROUP"}}
	recent := service{protocol: "netbios", first: arrival.Add(time.Minute), last: arrival.Add(time.Minute), expires: arrival.Add(2 * time.Hour), fields: map[string]string{"name": "NEW"}}
	if got := recent.merge(service{protocol: "netbios", first: recent.first, last: recent.last, fields: map[string]string{"name": "OTHER"}}); got.fields["name"] != "NEW" {
		t.Errorf("another one from the same instant won: %+v", got)
	}
	for what, got := range map[string]service{"in order": old.merge(recent), "late": recent.merge(old)} {
		if got.fields["name"] != "NEW" || got.fields["workgroup"] != "GROUP" || !got.first.Equal(old.first) || !got.last.Equal(recent.last) || !got.expires.Equal(recent.expires) {
			t.Errorf("%s: %+v", what, got)
		}
	}
	// An announcement over SSDP or mDNS is complete, so what it leaves out is gone.
	old.protocol, recent.protocol = "upnp", "upnp"
	if got := old.merge(recent); got.fields["workgroup"] != "" {
		t.Errorf("an old header stayed: %+v", got)
	}
}

func TestCleanText(t *testing.T) {
	t.Parallel()
	if got := clean("a\x00b"); got != "a\uFFFDb" {
		t.Errorf("clean: %q", got)
	}
	long := strings.Repeat("ü", 200) // 400 bytes
	if got := short(long); len(got) > maxName || !strings.HasPrefix(long, got) || len(got)%2 != 0 {
		t.Errorf("short cut %d bytes to %d", len(long), len(got))
	}
}

func TestStepsOf(t *testing.T) {
	t.Parallel()
	at := func(seconds ...int) (list []time.Time) {
		for _, s := range seconds {
			list = append(list, arrival.Add(time.Duration(s)*time.Second))
		}
		return list
	}
	if got, want := stepsOf(at(600, 0, 10, 59, 60, 119, 3000, 3001), time.Minute), at(0, 60, 600, 3000, 3001); !slices.Equal(got, want) {
		t.Errorf("stepsOf = %v, want %v", got, want)
	}
	if got := stepsOf(nil, time.Minute); got != nil {
		t.Errorf("stepsOf(nil) = %v", got)
	}
}

// Anyone can put any address into a packet. One that belongs to a network somewhere else isn't
// taken from whoever has it there: the packet only shows that its sender is here.
func TestAddressesFromElsewhereDontCount(t *testing.T) {
	t.Parallel()
	const routed = "198.51.100.20"
	for name, tc := range map[string]struct {
		change func(*envelopev1.PassiveEvent)
		want   string
	}{
		"passive/arp_announcement.json": {
			func(p *envelopev1.PassiveEvent) { p.GetArp().SenderIp = addrBytes(routed) }, "02:00:5e:00:00:0a arp",
		},
		"passive/dhcp_rebind.json": {
			func(p *envelopev1.PassiveEvent) { p.GetDhcp().ClientIp = addrBytes(routed) }, "02:00:5e:00:00:0a dhcp",
		},
		"passive/dhcp_ack_relayed.json": {
			func(p *envelopev1.PassiveEvent) {
				p.GetDhcp().ClientIp, p.GetDhcp().YourIp = nil, addrBytes(routed)
			}, "02:00:5e:00:00:0b dhcp",
		},
	} {
		e := read(t, name, func(env *envelopev1.Envelope) { tc.change(env.GetPassive()) })
		if got := told(e); got[len(got)-1] != tc.want {
			t.Errorf("%s with an address of the annex says %q, want %q at the end", name, got, tc.want)
		}
		if e.ignored["address_elsewhere"] != 1 {
			t.Errorf("%s: ignored %v, want one address_elsewhere", name, e.ignored)
		}
	}

	// The same network on another interface is somewhere else too.
	n := theNetwork()
	for _, tc := range []struct {
		eye, iface, space, ip string
		want                  bool
	}{
		{"eye-1", "vlan30", "as-example", "192.0.2.10", false},
		{"eye-1", "vlan40", "as-example", "192.0.2.10", true},
		{"eye-2", "vlan30", "as-example", "192.0.2.10", true},
		{"eye-1", "vlan30", "as-example", routed, true},
		{"eye-1", "vlan30", "another", routed, false},
		{"eye-1", "vlan30", "as-example", "203.0.113.9", false}, // it's in no range
		{"eye-1", "vlan30", "as-example", "fe80::1", false},
	} {
		if got := n.elsewhere(tc.eye, tc.iface, tc.space, netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("%s in %s, heard by %s on %s: elsewhere is %t, want %t", tc.ip, tc.space, tc.eye, tc.iface, got, tc.want)
		}
	}
}

func addrBytes(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
