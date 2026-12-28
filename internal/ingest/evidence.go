package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/parsers/dhcp"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

// evidence is what one organization's messages say, in the terms of the identity engine, and
// the rest of what they say, which waits until the engine has worked out who is who.
type evidence struct {
	net *network
	cfg *Config
	// proxies are the MACs that answer ARP for others, by address space.
	proxies map[place]bool
	// own are addresses that such MACs have themselves. See findOwn.
	own map[held]bool
	// homes are the links that addresses are known to be on, for the ones that were looked up.
	homes map[identity.AddrKey]home
	// signs are the days on which there was a sign of anybody at an address.
	signs map[identity.AddrKey]signs
	// noticed is who noticed whom on which day.
	noticed map[block]*hosts
	// entries are whose the addresses are that somebody entered into a router by hand.
	entries map[identity.AddrKey]identity.MAC
	// asked is who asked for an address by ARP, and on which day last. routers are the routers that DHCP names.
	asked   map[question]string
	reached []reached // hosts that a router has just reached
	told    []stated
	states  []statesRead // which entries routers say something of
	routers map[named]string
	// given is what DHCP servers give to their clients, and on which day last. See noteGiven.
	given map[given]string
	// known says which MACs have a device, for the ones that were looked up.
	known map[identity.MAC]bool
	// deletions says whether any device was deleted lately. See dropDeleted.
	deletions bool
	// checked are the MAC addresses that the messages are about, and when each was deleted, as far as anybody knew. The zero time:
	// it wasn't. See deletedSince.
	checked      map[string]map[identity.MAC]time.Time
	lastDeletion *time.Time
	// trusted is what lastDeletion and the messages are judged by. See inventory.Trusted.
	trusted time.Time

	// yieldToPolls applies only to deliveries outside the switches lock.
	yieldToPolls bool

	batch identity.Batch
	// services, clients and servers are for after the engine.
	services  []announcement
	clients   []dhcpClient
	v6clients []dhcpv6Client
	servers   []dhcpServer
	dns       []namedDNS
	// askers are the DHCP clients that use no address yet. See settleAskers.
	askers []asker
	// grants are addresses that DHCP servers have given to clients, and hearsay is what others have
	// said about clients. See settleGrants and settleHearsay.
	grants   []identity.Observation
	refusals []saying // the grants that don't count
	// chassis are LLDP frames from ports of switches. See settleChassis.
	chassis []chassisOf
	hearsay []dhcpClient
	// vouched has who said it first that a virtual gateway has an address.
	vouched map[gatewayKey]heard
	// events are about the evidence itself, and not about any device.
	events []*eventsv1.Event
	// neighbors are who announced themselves to an eye.
	neighbors []eyeNeighbor
	// ahead is how far each eye's clock was, if it was too far.
	ahead map[string]time.Duration
	// changes is how many each allowance has to pay for.
	changes map[pool]int
	// read counts the bindings that had to be read at each address, by who reported them, and reread is how
	// many of those each allowance has to pay for.
	read   map[openedBy]int
	reread map[pool]int
	// ignored counts the rows and events that say nothing here, by reason.
	ignored map[string]int
}

// place is a MAC in an address space.
type place struct {
	space string
	mac   identity.MAC
}

// held is an address that a MAC has.
type held struct {
	place
	ip netip.Addr
}

func newEvidence(org string, now time.Time, n *network, cfg *Config, proxies map[place]bool) *evidence {
	return &evidence{
		net: n, cfg: cfg, proxies: proxies, own: map[held]bool{}, batch: identity.Batch{Org: identity.OrgID(org), Now: now},
		homes: map[identity.AddrKey]home{}, signs: map[identity.AddrKey]signs{}, noticed: map[block]*hosts{}, entries: map[identity.AddrKey]identity.MAC{}, asked: map[question]string{}, routers: map[named]string{}, given: map[given]string{}, known: map[identity.MAC]bool{}, ahead: map[string]time.Duration{}, changes: map[pool]int{}, ignored: map[string]int{},
	}
}

func (e *evidence) ignore(reason string) { e.ignored[reason]++ }

// macOf decodes a MAC. An empty field is the zero value, "no MAC".
func macOf(b []byte) identity.MAC {
	var m identity.MAC
	copy(m[:], b)
	return m
}

// ipOf decodes an address. An empty field is the zero value.
func ipOf(b []byte) netip.Addr {
	a, _ := netip.AddrFromSlice(b)
	return a
}

// linkOn names the segment that an eye's interface is on. Link-local addresses are unique
// there and nowhere else.
func linkOn(o origin, iface string) identity.LinkID { return identity.LinkID(o.eye + "/" + iface) }

// ---------------------------------------------------------------- snapshots

// addRun takes in the rows of a whole snapshot. baseline says that the run is from the first
// complete cycle of new coverage.
func (e *evidence) addRun(r *run, baseline bool) {
	if r.ahead > 0 {
		e.ahead[r.eye] = max(e.ahead[r.eye], r.ahead)
	}
	base := identity.Observation{
		Method: identity.Method(r.method()), Reporter: r.eye, ReceivedAt: r.received,
		Interval: r.interval(e.net), Baseline: baseline,
	}
	if r.rng.ID != "" {
		base.Space, base.Site = identity.SpaceID(r.rng.Space), identity.SiteID(r.rng.Site)
		base.Link = linkOn(r.origin, r.rng.Interface)
		base.Place = e.net.placeOn(r.eye, r.rng.Interface, r.rng.Space)
	}
	switch rows := r.rows.GetRows().(type) {
	case *envelopev1.SnapshotChunk_ArpSweep:
		e.addSweep(r, base, rows.ArpSweep.GetRows())
	case *envelopev1.SnapshotChunk_ArpRefresh:
		for _, row := range rows.ArpRefresh.GetRows() {
			if row.GetRepliedAt() == nil {
				continue // the absence rules read those from the run itself
			}
			o := base
			o.IP, o.MAC, o.ObservedAt = ipOf(row.GetIp()), macOf(row.GetMac()), row.GetRepliedAt().AsTime()
			e.addReply(r, o)
		}
	case *envelopev1.SnapshotChunk_IpSweep:
		e.addAnswers(r, base, rows.IpSweep.GetRows())
	case *envelopev1.SnapshotChunk_Ipv6Probe:
		for _, row := range rows.Ipv6Probe.GetRows() {
			o := e.on(r, base, ipOf(row.GetIp()))
			o.MAC, o.ObservedAt = macOf(row.GetMac()), row.GetRepliedAt().AsTime()
			e.batch.Observations = append(e.batch.Observations, o)
		}
	case *envelopev1.SnapshotChunk_NeighborTable:
		for _, row := range rows.NeighborTable.GetRows() {
			// Without a time or a MAC, the kernel never had proof of it. What someone put into the
			// table by hand proves nothing either.
			if row.GetConfirmedAt() == nil || row.GetMac() == nil ||
				row.GetState() == envelopev1.NeighborState_NEIGHBOR_STATE_PERMANENT || row.GetState() == envelopev1.NeighborState_NEIGHBOR_STATE_NOARP {
				e.ignore("unproven_neighbor")
				continue
			}
			o := e.on(r, base, ipOf(row.GetIp()))
			o.MAC, o.ObservedAt = macOf(row.GetMac()), row.GetConfirmedAt().AsTime()
			if e.proxies[place{string(o.Space), o.MAC}] {
				e.signBy(witness{eye: r.eye}, spokenFor, string(o.Space), o.IP, o.ObservedAt, r.started, r.received)
				e.ignore("proxy_arp")
				continue
			}
			e.signBy(witness{eye: r.eye, how: howHeard}, seen, string(o.Space), o.IP, o.ObservedAt, r.started, r.received)
			e.batch.Observations = append(e.batch.Observations, o)
		}
	case *envelopev1.SnapshotChunk_ReverseDns:
		e.addLookups(r, rows.ReverseDns.GetRows())
	}
}

// on completes an observation from a run on an interface.
func (e *evidence) on(r *run, base identity.Observation, ip netip.Addr) identity.Observation {
	i := r.header.GetTarget().GetInterface()
	base.IP = e.here(r.eye, i.GetName(), i.GetAddressSpaceId(), ip)
	base.Space, base.Link = identity.SpaceID(i.GetAddressSpaceId()), linkOn(r.origin, i.GetName())
	base.Site = identity.SiteID(e.net.siteOn(r.origin, i.GetName(), i.GetAddressSpaceId(), ip))
	base.Place = e.net.placeOn(r.eye, i.GetName(), i.GetAddressSpaceId())
	return base
}

// here returns an address that a host on an interface says it has, or no address if that one
// belongs to a network somewhere else. Then all it shows is that the host is there. Otherwise any
// host could take the place of any other, on networks that it has no part in.
func (e *evidence) here(eye, iface, space string, ip netip.Addr) netip.Addr {
	if ip.IsValid() && e.net.elsewhere(eye, iface, space, ip) {
		e.ignore("address_elsewhere")
		return netip.Addr{}
	}
	return ip
}

// addReply takes in an ARP reply to a run on a range. A MAC that answers for others only
// shows that it's there itself, unless the address is its own.
func (e *evidence) addReply(r *run, o identity.Observation) {
	if !r.rng.Prefix.Contains(o.IP) {
		e.ignore("outside_range") // anyone can write anything into a reply
		return
	}
	if p := (place{r.rng.Space, o.MAC}); e.proxies[p] && !e.own[held{p, o.IP}] {
		e.signBy(eyeRun(r), spokenFor, r.rng.Space, o.IP, o.ObservedAt, r.started, r.received)
		e.ignore("proxy_arp")
		o.IP = netip.Addr{}
	} else {
		e.signBy(eyeRun(r), seen, r.rng.Space, o.IP, o.ObservedAt, r.started, r.received)
	}
	e.batch.Observations = append(e.batch.Observations, o)
}

func (e *evidence) addSweep(r *run, base identity.Observation, rows []*envelopev1.ArpSweepRow) {
	for _, row := range rows {
		o := base
		o.IP, o.MAC, o.ObservedAt = ipOf(row.GetIp()), macOf(row.GetMac()), row.GetRepliedAt().AsTime()
		e.addReply(r, o)
	}
	if !r.header.GetComplete() {
		return
	}
	e.batch.Sweeps = append(e.batch.Sweeps, identity.Sweep{
		ID: r.header.GetSnapshotId(), Range: r.rng.ID, Space: identity.SpaceID(r.rng.Space),
		Prefix: r.rng.Prefix, Skipped: r.skipped(), StartedAt: r.started, FinishedAt: r.finished,
		ReceivedFrom: r.received, ReceivedUntil: r.received,
	})
}

func (e *evidence) addAnswers(r *run, base identity.Observation, rows []*envelopev1.IpSweepRow) {
	blanket := r.header.GetIpSweepRun().GetBlanketResponder()
	for _, row := range rows {
		o := base
		o.IP, o.ObservedAt = ipOf(row.GetIp()), row.GetAnsweredAt().AsTime()
		switch {
		case !r.rng.Prefix.Contains(o.IP):
			e.ignore("outside_range")
			continue
		case blanket && row.GetAnswer() != envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY:
			e.signBy(eyeRun(r), spokenFor, r.rng.Space, o.IP, o.ObservedAt, r.started, r.received)
			e.ignore("blanket_responder")
			continue
		}
		e.signBy(eyeRun(r), seen, r.rng.Space, o.IP, o.ObservedAt, r.started, r.received)
		// Only an eye on the address's own segment can find out its MAC, or its router.
		o.NoBindingSource = !e.net.readBy(r.rng.ID, r.finished) && !slices.ContainsFunc(e.net.covering(r.rng.Space, o.IP), func(x rangeRow) bool { return x.Attached })
		e.batch.Observations = append(e.batch.Observations, o)
	}
}

func (e *evidence) addLookups(r *run, rows []*envelopev1.ReverseDnsRow) {
	_, _, space, _ := r.target()
	outcomes := map[envelopev1.ReverseDnsOutcome]identity.Outcome{
		envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES:   identity.LookupNames,
		envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NO_NAME: identity.LookupNoName,
		envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_FAILED:  identity.LookupFailed,
	}
	for _, row := range rows {
		ip := ipOf(row.GetIp())
		// The eyes that count are those assigned to the address's range. If it's in none, they're
		// the ones on the interface where it was found.
		ranges := e.net.covering(space, ip)
		mine := slices.ContainsFunc(ranges, func(x rangeRow) bool { return x.Eye == r.eye })
		if !mine && (len(ranges) > 0 || r.rng.ID != "") {
			e.ignore("another_eyes_address")
			continue
		}
		if e.net.excluded(space, ip) {
			e.ignore("excluded")
			continue
		}
		l := identity.LookupObservation{
			Space: identity.SpaceID(space), IP: ip, Reporter: r.eye, LookedUpAt: row.GetLookedUpAt().AsTime(), ReceivedAt: r.received,
			Outcome: outcomes[row.GetOutcome()],
		}
		for _, name := range row.GetNames() {
			if name = mdns.HostName(name); name != "" {
				l.Names = append(l.Names, clean(name))
			}
		}
		if l.Outcome == identity.LookupNames && len(l.Names) == 0 {
			l.Outcome = identity.LookupNoName
		}
		e.batch.Lookups = append(e.batch.Lookups, l)
	}
}

// ---------------------------------------------------------------- passive events

// addEvent takes in one passive event.
func (e *evidence) addEvent(m *message, baseline bool) {
	p := m.passive
	e.addNeighbor(m)
	space := p.GetInterface().GetAddressSpaceId()
	if space == "" {
		// The physical port, where only the switch itself is heard. It gets its place in the
		// inventory when it's polled.
		e.ignore("no_address_space")
		return
	}
	h := heard{
		origin: m.origin, space: space, iface: p.GetInterface().GetName(), baseline: baseline,
		at: p.GetObservedAt().AsTime(), received: m.received,
		srcMAC: macOf(p.GetSource().GetMac()), srcIP: ipOf(p.GetSource().GetIp()),
	}
	if _, ahead := hold(h.at, h.received); ahead > 0 {
		e.ahead[m.eye] = max(e.ahead[m.eye], ahead)
	}
	e.signHeard(seen, h, h.srcIP)
	switch ev := p.GetEvent().(type) {
	case *envelopev1.PassiveEvent_Arp:
		e.addARP(h, ev.Arp)
	case *envelopev1.PassiveEvent_Ndp:
		e.addNDP(h, ev.Ndp)
	case *envelopev1.PassiveEvent_Dhcp:
		e.addDHCP(h, ev.Dhcp)
	case *envelopev1.PassiveEvent_Dhcpv6:
		e.addDHCPv6(h, ev.Dhcpv6)
	case *envelopev1.PassiveEvent_Mdns:
		e.addMDNS(h, ev.Mdns)
	case *envelopev1.PassiveEvent_Ssdp:
		e.present(h, identity.MethodSSDP)
		e.services = append(e.services, announcement{heard: h, ssdp: ev.Ssdp})
	case *envelopev1.PassiveEvent_Netbios:
		e.addNetBIOS(h, ev.Netbios)
	case *envelopev1.PassiveEvent_Lldp:
		e.addLLDP(h, ev.Lldp)
	case *envelopev1.PassiveEvent_Cdp:
		e.present(h, identity.MethodCDP)
	}
}

// heard is where and when a packet was heard, and who sent it.
type heard struct {
	origin
	space, iface string
	baseline     bool
	at, received time.Time
	// srcMAC and srcIP are from the packet's own headers.
	srcMAC identity.MAC
	srcIP  netip.Addr
}

// observe adds a pair that a packet shows in use. Without a valid address, it only shows that
// the MAC is there.
func (e *evidence) observe(h heard, method identity.Method, mac identity.MAC, ip netip.Addr) {
	if !mac.IsZero() {
		if _, gateway := identity.ParseVirtualGateway(mac); gateway && mac != h.srcMAC && !h.srcMAC.IsZero() {
			e.vouch(h, mac, ip)
		}
		e.batch.Observations = append(e.batch.Observations, e.observation(h, method, mac, ip))
	}
}

func (e *evidence) observation(h heard, method identity.Method, mac identity.MAC, ip netip.Addr) identity.Observation {
	ip = e.here(h.eye, h.iface, h.space, ip)
	e.signHeard(seen, h, ip)
	return identity.Observation{
		Space: identity.SpaceID(h.space), Site: identity.SiteID(e.net.siteOn(h.origin, h.iface, h.space, ip)), Link: linkOn(h.origin, h.iface),
		IP: ip, MAC: mac, Method: method, Reporter: h.eye, ObservedAt: h.at, ReceivedAt: h.received, Baseline: h.baseline,
		Place: e.net.placeOn(h.eye, h.iface, h.space),
	}
}

// present says that the packet's sender is there, whatever it's talking about.
func (e *evidence) present(h heard, method identity.Method) {
	e.observe(h, method, h.srcMAC, netip.Addr{})
}

// forOthers reports whether a packet claims an address for a MAC that isn't its sender's. A
// wireless controller does that for clients, and goes on after they have left. A virtual
// gateway's MAC may well come from the router behind it.
func forOthers(h heard, claimed identity.MAC) bool {
	_, gateway := identity.ParseVirtualGateway(claimed)
	return claimed != h.srcMAC && !gateway
}

func (e *evidence) addARP(h heard, a *envelopev1.ArpEvent) {
	mac, ip := macOf(a.GetSenderMac()), ipOf(a.GetSenderIp())
	reply := a.GetOperation() == envelopev1.ArpOperation_ARP_OPERATION_REPLY
	switch {
	case forOthers(h, mac), reply && e.proxies[place{h.space, mac}]:
		e.signHeard(spokenFor, h, ip)
		e.ignore("proxy_arp")
		e.present(h, identity.MethodARP)
	default:
		if a.GetOperation() == envelopev1.ArpOperation_ARP_OPERATION_REQUEST {
			e.ask(h, mac, ip, ipOf(a.GetTargetIp()))
		}
		e.observe(h, identity.MethodARP, mac, ip) // in a probe, the address is 0.0.0.0
	}
}

func (e *evidence) addNDP(h heard, n *envelopev1.NdpEvent) {
	var mac identity.MAC
	var ip netip.Addr
	switch msg := n.GetMessage().(type) {
	case *envelopev1.NdpEvent_NeighborSolicitation:
		mac, ip = macOf(msg.NeighborSolicitation.GetSourceLinkMac()), h.srcIP
	case *envelopev1.NdpEvent_NeighborAdvertisement:
		mac, ip = macOf(msg.NeighborAdvertisement.GetTargetLinkMac()), ipOf(msg.NeighborAdvertisement.GetTargetIp())
	case *envelopev1.NdpEvent_RouterAdvertisement:
		e.addNamedDNS(h, msg.RouterAdvertisement.GetDnsServerIps())
	}
	if mac.IsZero() || forOthers(h, mac) {
		e.present(h, identity.MethodND)
		return
	}
	e.observe(h, identity.MethodND, mac, ip)
}

func (e *evidence) addDHCP(h heard, d *envelopev1.DhcpEvent) {
	e.signDHCP(h, d)
	if t := d.GetType(); t == envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_OFFER || t == envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK { // a server's own
		e.addNamedDNS(h, d.GetDnsServerIps())
		e.addGiven(h, d)
	}
	if ip := ipOf(d.GetServerIp()); ip.IsValid() && !ip.IsUnspecified() {
		e.servers = append(e.servers, dhcpServer{heard: h, ip: ip})
	}
	if fromClient(d.GetType()) && len(usedIn(d)) == 0 {
		e.askers = append(e.askers, asker{heard: h, message: d})
		return
	}
	e.addClient(h, d)
}

func fromClient(t envelopev1.DhcpMessageType) bool {
	switch t {
	case envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DECLINE, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_RELEASE,
		envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_INFORM:
		return true
	}
	return false
}

// usedIn returns the addresses that a DHCP message shows its client using.
func usedIn(d *envelopev1.DhcpEvent) []netip.Addr {
	return identity.DHCPv4Uses(identity.DHCPv4Type(d.GetType()), ipOf(d.GetClientIp()), ipOf(d.GetYourIp())) //nolint:gosec // option 53 is one byte
}

// addClient takes in what a DHCP message says about its client.
func (e *evidence) addClient(h heard, d *envelopev1.DhcpEvent) {
	client := macOf(d.GetClientMac())
	e.present(h, identity.MethodDHCP)
	own := client == h.srcMAC
	// The client is there even when a relay passed its message on.
	if fromClient(d.GetType()) && !own {
		e.observe(h, identity.MethodDHCP, client, netip.Addr{})
	}
	for _, ip := range usedIn(d) {
		if own {
			e.observe(h, identity.MethodDHCP, client, ip)
		} else if !client.IsZero() {
			e.grants = append(e.grants, e.observation(h, identity.MethodDHCP, client, ip))
		}
	}
	if !fromClient(d.GetType()) || client.IsZero() {
		return
	}
	c := dhcpClient{
		heard: h, mac: client, vendorClass: clean(d.GetVendorClass()), fingerprint: dhcp.Fingerprint(d.GetParameterRequestList()),
		hostname: clean(d.GetHostname()),
	}
	if own {
		e.describe(c)
	} else {
		e.hearsay = append(e.hearsay, c)
	}
}

// describe takes in what a client says about itself.
func (e *evidence) describe(c dhcpClient) {
	if c.hostname != "" {
		e.name(c.heard, identity.NameDHCP, c.hostname, c.mac, netip.Addr{}, false)
	}
	if _, gateway := identity.ParseVirtualGateway(c.mac); !gateway { // which of the routers behind it asked isn't known
		e.clients = append(e.clients, c)
	}
}

// settleHearsay takes in what DHCP messages say about clients that haven't sent them themselves. A
// relay or a repeater passes such messages on. But anybody can make one up, and give somebody else's
// device a name, so it only counts for a client that isn't known otherwise. A known device says by
// itself what it's called. This goes by what admitNew has loaded.
func (e *evidence) settleHearsay() {
	for _, c := range e.hearsay {
		if _, gateway := identity.ParseVirtualGateway(c.mac); e.known[c.mac] && !gateway {
			e.ignore("said_by_somebody_else")
			continue
		}
		e.describe(c)
	}
	e.hearsay = nil
}

// inUse is how lately somebody else has to have been seen with an address for a DHCP server's word not
// to be enough. Whoever is there is found every few minutes.
const inUse = 15 * time.Minute

// refusedEach is how many grants that don't count are remembered for each eye in refusedIn. If one is
// delivered again, more may be known, and it would count after all.
const (
	refusedEach = 200
	refusedIn   = 5 * time.Minute
)

func (e *evidence) refuseGrant(o identity.Observation, why string) {
	e.ignore(why)
	e.refusals = append(e.refusals, refusal(o))
}

func refusal(o identity.Observation) saying {
	at, _ := hold(o.ObservedAt, o.ReceivedAt)
	return saying{o.Reporter, "", at.Truncate(refusedIn), o.MAC.String() + " " + o.IP.String() + " " + at.Format(time.RFC3339Nano)}
}

// dropRefused drops the grants that haven't counted before.
func (e *evidence) dropRefused(ctx context.Context, tx pgx.Tx) error {
	var eyes, said []string
	var stretches []time.Time
	for _, o := range e.grants {
		r := refusal(o)
		eyes, stretches, said = append(eyes, r.eye), append(stretches, r.stretch), append(said, r.said)
	}
	if len(eyes) == 0 {
		return nil
	}
	rows, _ := tx.Query(ctx, `SELECT o.said FROM unnest($2::text[], $3::timestamptz[], $4::text[]) AS u (eye, stretch, said)
		JOIN overheard o ON o.org_id = $1 AND o.eye_id = u.eye AND o.kind = 'refused' AND o.subject = '' AND o.stretch = u.stretch AND o.said = u.said`,
		string(e.batch.Org), eyes, stretches, said)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: finding out which addresses that were given away didn't count: %w", err)
	}
	e.grants = slices.DeleteFunc(e.grants, func(o identity.Observation) bool { return slices.Contains(list, refusal(o).said) })
	return nil
}

// settleGrants takes in the addresses that DHCP servers have given to clients, unless somebody else
// was using the address by then. The client shows by itself that it does. Without that, whoever makes
// up an answer could have two others fight over an address.
func (e *evidence) settleGrants(ctx context.Context, tx pgx.Tx) error {
	var index []int32
	var spaces, macs []string
	var ips []netip.Addr
	var times []time.Time
	for n, o := range e.grants {
		if o.IP.IsValid() {
			at, _ := hold(o.ObservedAt, o.ReceivedAt)
			index, spaces, ips = append(index, int32(n)), append(spaces, string(o.Space)), append(ips, o.IP.Unmap()) //nolint:gosec // a batch is small
			macs, times = append(macs, o.MAC.String()), append(times, at)
		}
	}
	taken := map[int]bool{}
	if len(ips) > 0 {
		rows, _ := tx.Query(ctx, `SELECT DISTINCT g.n FROM unnest($2::integer[], $3::text[], $4::inet[], $5::macaddr[], $6::timestamptz[]) AS g (n, space, ip, mac, at)
			JOIN bindings b ON b.org_id = $1 AND b.address_space_id = g.space AND b.ip = g.ip AND b.mac IS NOT NULL AND b.mac <> g.mac
				AND b.opened_at <= g.at AND (b.closed_at IS NULL OR b.closed_at > g.at) AND b.last_observed >= g.at - $7::interval
			WHERE NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = b.device_id AND m.mac = g.mac)`,
			string(e.batch.Org), index, spaces, ips, macs, times, inUse)
		var n int32
		if _, err := pgx.ForEachRow(rows, []any{&n}, func() error { taken[int(n)] = true; return nil }); err != nil {
			return fmt.Errorf("ingest: finding out who has the addresses that were given away: %w", err)
		}
	}
	for n, o := range e.grants {
		if taken[n] {
			e.refuseGrant(o, "given_to_somebody_else")
			continue
		}
		e.batch.Observations = append(e.batch.Observations, o)
	}
	_, _, err := e.count(ctx, tx, "refused", refusedEach, e.refusals)
	e.grants, e.refusals = nil, nil
	return err
}

func (e *evidence) addDHCPv6(h heard, d *envelopev1.Dhcpv6Event) {
	if t := d.GetType(); t == envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_ADVERTISE || t == envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REPLY {
		e.addNamedDNS(h, d.GetDnsServerIps())
	}
	e.present(h, identity.MethodDHCPv6)
	relayed := d.RelayPeerIp != nil || d.RelayLinkIp != nil
	var addrs []netip.Addr
	for _, a := range d.GetAddresses() {
		addrs = append(addrs, ipOf(a.GetIp()))
	}
	for _, ip := range identity.DHCPv6Uses(identity.DHCPv6Type(d.GetType()), relayed, addrs) { //nolint:gosec // the type is one byte
		e.observe(h, identity.MethodDHCPv6, h.srcMAC, ip)
	}
	if duid := d.GetServerDuid(); len(duid) > 0 {
		e.servers = append(e.servers, dhcpServer{heard: h, duid: duid})
	}
	// Only a direct client message carries the sender's own options and vendor class. Relayed packets
	// have the relay's MAC as source, and server replies belong to the server, not the client.
	if !relayed && fromClientV6(d.GetType()) && !h.srcMAC.IsZero() {
		if _, gateway := identity.ParseVirtualGateway(h.srcMAC); !gateway {
			opts := dhcp.Fingerprint(d.GetOptionRequestList())
			vcs := d.GetVendorClasses()
			if len(vcs) == 0 {
				if opts != "" {
					e.v6clients = append(e.v6clients, dhcpv6Client{heard: h, options: opts})
				}
			} else {
				for _, vc := range vcs {
					var ent string
					if n := vc.GetEnterpriseNumber(); n > 0 {
						ent = strconv.FormatUint(uint64(n), 10)
					}
					var parts []string
					for _, s := range vc.GetClasses() {
						if s = clean(s); s != "" {
							parts = append(parts, s)
						}
					}
					cls := strings.Join(parts, " ")
					if opts != "" || ent != "" || cls != "" {
						e.v6clients = append(e.v6clients, dhcpv6Client{heard: h, enterprise: ent, class: cls, options: opts})
					}
				}
			}
		}
	}
}

func fromClientV6(t envelopev1.Dhcpv6MessageType) bool {
	switch t {
	case envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_SOLICIT,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REQUEST,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_CONFIRM,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RENEW,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REBIND,
		envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_INFORMATION_REQUEST:
		return true
	default:
		return false
	}
}

func (e *evidence) addMDNS(h heard, ev *envelopev1.MdnsEvent) {
	if ev.GetUnanswered() == nil {
		e.present(h, identity.MethodMDNS)
	}
	e.services = append(e.services, announcement{heard: h, mdns: ev})
}

func (e *evidence) addNetBIOS(h heard, n *envelopev1.NetbiosEvent) {
	e.present(h, identity.MethodNetBIOS)
	switch n.GetType() {
	case envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION, envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REFRESH,
		envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE:
	default:
		return // the other messages are about someone else's names, or names that are given up
	}
	a := announcement{heard: h}
	a.netbios.name, a.netbios.workgroup = netbiosNames(n)
	if a.netbios.name == "" && a.netbios.workgroup == "" {
		return
	}
	if a.netbios.name != "" {
		// The sender's MAC is its own only if it's on this segment.
		if slices.ContainsFunc(e.net.covering(h.space, h.srcIP), func(r rangeRow) bool {
			return r.Attached && r.Eye == h.eye && r.Interface == h.iface
		}) {
			e.name(h, identity.NameNetBIOS, a.netbios.name, h.srcMAC, netip.Addr{}, false)
		} else {
			a.netbios.elsewhere = true // it's named by its address, once that's known to be one of here
		}
	}
	e.services = append(e.services, a)
}

// netbiosNames returns the computer's name and its workgroup, as far as the message has them.
func netbiosNames(n *envelopev1.NetbiosEvent) (name, workgroup string) {
	for _, x := range n.GetNames() {
		switch suffix := x.GetSuffix(); {
		case x.GetGroup() && (suffix == 0x00 || suffix == 0x1e) && workgroup == "":
			workgroup = clean(x.GetName())
		case !x.GetGroup() && (suffix == 0x00 || suffix == 0x20) && name == "":
			name = clean(x.GetName())
		}
	}
	return name, workgroup
}

func (e *evidence) addLLDP(h heard, l *envelopev1.LldpEvent) {
	// The frame comes from one port of the switch. The chassis says which switch.
	if id := l.GetSystem().GetChassisId(); id.GetSubtype() == envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS && len(id.GetValue()) == 6 {
		if chassis := macOf(id.GetValue()); chassis != h.srcMAC {
			e.chassis = append(e.chassis, chassisOf{h, chassis})
			return
		}
	}
	e.present(h, identity.MethodLLDP)
}

// chassisOf is an LLDP frame that says it's from a switch with another MAC than the port's.
type chassisOf struct {
	heard
	chassis identity.MAC
}

// chassisIn is how long a port belongs to the switch that it has named first. Otherwise one device
// could name any number of them, and each would be a new device.
const chassisIn = 6 * time.Hour

// settleChassis finds out which device each LLDP frame is from.
func (e *evidence) settleChassis(ctx context.Context, tx pgx.Tx) error {
	of := make([]saying, len(e.chassis))
	for i, c := range e.chassis {
		at, _ := hold(c.at, c.received)
		of[i] = saying{c.eye, c.space + " " + c.srcMAC.String(), at.Truncate(chassisIn), c.chassis.String()}
	}
	fresh, known, err := e.count(ctx, tx, "chassis", 1, of)
	if err != nil {
		return err
	}
	for i, c := range e.chassis {
		if fresh[of[i]] || known[of[i]] {
			c.srcMAC = c.chassis
		} else {
			e.ignore("another_chassis")
		}
		e.present(c.heard, identity.MethodLLDP)
	}
	e.chassis = nil
	return nil
}

// name adds a name that came with a MAC, or that's about an address.
func (e *evidence) name(h heard, src identity.NameSource, name string, mac identity.MAC, ip netip.Addr, reflected bool) {
	e.batch.Names = append(e.batch.Names, identity.NameObservation{
		Space: identity.SpaceID(h.space), MAC: mac, IP: ip, Source: src, Name: short(name), Reporter: h.eye,
		ObservedAt: h.at, ReceivedAt: h.received, Reflected: reflected,
	})
}

// maxName is more than any name can have: DNS allows 255 bytes.
const maxName = 255

func short(s string) string {
	if len(s) <= maxName {
		return s
	}
	cut := maxName
	for cut > 0 && s[cut]&0xC0 == 0x80 { // not in the middle of a character
		cut--
	}
	return s[:cut]
}
