package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/dhcp"
	"github.com/melonsmasher/panoptes/internal/parsers/lldpcdp"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
	"github.com/melonsmasher/panoptes/internal/parsers/netbios"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

const (
	// listenRetry is how long to wait before listening on an interface again after it failed.
	listenRetry = 5 * time.Second
	// maxEvents is how many events a second one interface can report. A busy network has far
	// fewer, and a hostile host mustn't push everything else out of the eye's outbox.
	maxEvents = 200
	// eventSize is how large one of those can be. A larger one counts as several.
	eventSize = 2 << 10
)

// Event is something that was heard on an interface.
type Event struct {
	// ConfigVersion is the version of the config that the eye was listening under.
	ConfigVersion uint64
	Event         *envelopev1.PassiveEvent
}

type protocols map[envelopev1.PassiveProtocol]bool

// captured is a frame that the filter let through.
type captured struct {
	frame    []byte // only good until the parser returns
	mac      macAddr
	src, dst netip.AddrPort // for UDP
	payload  []byte         // what's in the UDP packet
}

// A parser reads one frame of its protocol. It returns the event with its protocol, source
// and contents, and what in the frame was malformed. If there's no event, the error says why.
// It mustn't keep the frame.
type parser struct {
	parse func(*captured) (event *envelopev1.PassiveEvent, malformed []string, err error)
	// ignored is the error of a frame that's fine, but that there's no event for.
	ignored error
	// matches is whether a UDP packet with these ports is for it. It's nil for a protocol that
	// has an EtherType of its own.
	matches func(src, dst, search uint16) bool
}

// read calls the parser. Anybody can send the eye a frame, so if one makes a parser panic, only that
// frame is lost. Otherwise whoever knows of one could keep the eye from working at all.
func (r parser) read(p *captured) (event *envelopev1.PassiveEvent, malformed []string, err error) {
	defer func() {
		if why := recover(); why != nil {
			event, malformed, err = nil, nil, fmt.Errorf("the parser panicked, which is a bug: %v", why)
		}
	}()
	return r.parse(p)
}

// parsers has everything that can be listened for.
var parsers = map[envelopev1.PassiveProtocol]parser{
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP:    {parse: parseARPEvent, ignored: errNotReported},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP:    {parse: parseNDPEvent, ignored: errNotReported},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP:   {parse: wholeFrame(lldpcdp.ParseFrame), ignored: lldpcdp.ErrNotReported},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP:    {parse: wholeFrame(lldpcdp.ParseFrame), ignored: lldpcdp.ErrNotReported},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP:   {parse: wholeFrame(dhcp.ParseFrame), ignored: dhcp.ErrNotReported, matches: ports(portDHCPServer, portDHCPClient)},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6: {parse: wholeFrame(dhcp.ParseFrame), ignored: dhcp.ErrNotReported, matches: ports(portDHCPv6Client, portDHCPv6Server)},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS:   {parse: parseMDNSEvent, ignored: errNotReported, matches: ports(portMDNS)},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS: {
		parse: wholeFrame(netbios.ParseFrame), ignored: netbios.ErrNotReported, matches: ports(portNetBIOS),
	},
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP: {
		parse: parseSSDPEvent, ignored: errNotReported,
		// Answers to a search go to the port that it came from, and from any port.
		matches: func(src, dst, search uint16) bool { return src == portSSDP || dst == portSSDP || dst == search },
	},
}

func wholeFrame(parse func([]byte) (*envelopev1.PassiveEvent, []string, error)) func(*captured) (*envelopev1.PassiveEvent, []string, error) {
	return func(p *captured) (*envelopev1.PassiveEvent, []string, error) { return parse(p.frame) }
}

func ports(own ...uint16) func(src, dst, search uint16) bool {
	return func(src, dst, _ uint16) bool { return slices.Contains(own, src) || slices.Contains(own, dst) }
}

func (p *captured) source() *envelopev1.PacketSource {
	return &envelopev1.PacketSource{Mac: bytes.Clone(p.mac[:]), Ip: p.src.Addr().AsSlice()}
}

func parseMDNSEvent(p *captured) (*envelopev1.PassiveEvent, []string, error) {
	m, err := mdns.Parse(p.payload)
	var malformed []string
	if skipped := (*mdns.SkippedError)(nil); errors.As(err, &skipped) {
		malformed = []string{skipped.Error()}
	} else if err != nil {
		return nil, nil, err
	}
	// RFC 6762, section 6: a response from any other port isn't one.
	if m.Response && p.src.Port() != portMDNS {
		return nil, nil, fmt.Errorf("%w: a response that isn't from the mDNS port", errNotReported)
	}
	return &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS,
		Source:   p.source(),
		Event:    &envelopev1.PassiveEvent_Mdns{Mdns: &envelopev1.MdnsEvent{Report: &envelopev1.MdnsEvent_Message{Message: m}}},
	}, malformed, nil
}

func parseSSDPEvent(p *captured) (*envelopev1.PassiveEvent, []string, error) {
	e, err := ssdp.Parse(p.payload)
	if err != nil {
		return nil, nil, err
	}
	return &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP,
		Source:   p.source(),
		Event:    &envelopev1.PassiveEvent_Ssdp{Ssdp: e},
	}, nil, nil
}

// A listener captures on one interface, for as long as the config says the same about that. It
// also sends the light queries there.
type listener struct {
	e        *Engine
	cfg      *Config // the one that it started under
	iface    Interface
	limit    *limiter
	renewals *limiter // for asking again, which others bring about
	// byRequest is for asking who has an address that a host has asked for, and requested are those.
	byRequest *limiter
	requested *requested // nil if it doesn't ask for them
	// version is that of the config that's in force.
	version atomic.Uint64
	ctx     context.Context
	stop    context.CancelFunc
	work    sync.WaitGroup // the capture and the queries

	listen   protocols
	services *services // nil without mDNS

	// Only the goroutine that receives uses these.
	repeats *repeats
	sources *sources
	second  time.Time // the start of the second that reported counts for
	inIt    int       // events in that second, by what they cost

	mu     sync.Mutex
	at     *post // where it's listening, or nil while it can't
	asking bool
	health ListenHealth
}

// A post is a listener's place on the link.
type post struct {
	*station
	link hostLink
	// searchPort is the UDP port that the eye's searches come from. A socket holds it, so that
	// the host doesn't refuse the answers, but nothing is ever read from that.
	searchPort uint16
}

// ListenHealth is how the capture on an interface is doing.
type ListenHealth struct {
	Interface string
	// Listening is false while it can't. Then Err says why, and it keeps trying.
	Listening bool
	Err       error
	// Frames is how many frames were captured, and Events how many events came of them.
	Frames, Events uint64
	// Repeated is how many events weren't reported, because they said again what had just
	// been said. Malformed is how many frames couldn't be read, wholly or in part, and
	// LastMalformed says what was wrong with the last one.
	Repeated, Malformed uint64
	LastMalformed       string
	// Dropped is how many frames the host dropped because they weren't read in time, and
	// OverLimit how many events were dropped because there were too many.
	Dropped, OverLimit uint64
	// TooLoud is how many events were dropped because one MAC made too many. Loudest is the MAC
	// that has lost the most without keeping quiet in between, and LoudestLost how many that is.
	// It's empty if there was none.
	TooLoud     uint64
	Loudest     string
	LoudestLost uint64
	// Untracked is how often an mDNS record had to be ignored because too many were tracked, or too
	// many of its sender. Its service won't be noticed to end. UntrackedOf is who sent the last one.
	Untracked   uint64
	UntrackedOf string
}

// newListener prepares the frame decoder. Replaying a frame in memory
// must not open an interface or leave a retry loop running for each frame.
func newListener(e *Engine, under *configured, iface Interface) *listener {
	l := &listener{
		e: e, cfg: under.cfg, iface: iface, limit: under.limits[iface.Name], renewals: newLimiter(e.queue, max(iface.rate()/renewalShare, 1)), listen: protocols{}, repeats: newRepeats(), sources: newSources(),
		health: ListenHealth{Interface: iface.Name},
	}
	for _, p := range iface.Listen {
		l.listen[p] = true
	}
	if l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS] && !iface.Quiet {
		l.services = e.servicesOn(iface)
	}
	// Without listening for ARP, it wouldn't hear the answers.
	if l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP] && l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP] && !iface.Quiet {
		l.requested, l.byRequest = &requested{}, newLimiter(e.queue, max(iface.rate()/renewalShare, 1))
	}
	l.version.Store(under.cfg.Version)
	return l
}

func startListener(e *Engine, under *configured, iface Interface) *listener {
	l := newListener(e, under, iface)
	l.ctx, l.stop = context.WithCancel(context.Background())
	l.work.Go(func() { l.run(l.ctx) })
	return l
}

// run listens until ctx ends. If the interface or the guard fails, it tries again.
func (l *listener) run(ctx context.Context) {
	for ctx.Err() == nil {
		once, cancel := context.WithCancelCause(ctx)
		err := l.e.guarded(once, cancel, func() error { return l.capture(once) })
		if err != nil && once.Err() != nil {
			err = context.Cause(once)
		}
		cancel(nil)
		l.mu.Lock()
		l.health.Err = err
		l.mu.Unlock()
		_ = sleep(ctx, l.e.clk, listenRetry)
	}
}

// capture listens until something fails or ctx ends.
func (l *listener) capture(ctx context.Context) error {
	host, err := l.e.host()
	if err != nil {
		return err
	}
	link, err := l.e.attached(host, l.iface.Name)
	if err != nil {
		return err
	}
	search, release, err := l.e.joinGroups(link, l.listen)
	if err != nil {
		return fmt.Errorf("joining the multicast groups on %s: %w", link.name, err)
	}
	defer release()
	g := &gate{
		kind: questions, link: l.limit, paces: l.e.pacesOn(l.iface.Name),
		excluded: l.cfg.excluded(l.iface.AddressSpaceID, host),
	}
	receive := func(frame []byte, at time.Time) { l.receive(link, search, frame, at) }
	return l.e.onLink(ctx, link, g, passiveFilter(l.listen, search), receive, func(ctx context.Context, s *station) error {
		if err := s.conn.Join(l.linkGroups()); err != nil {
			return fmt.Errorf("joining the link's multicast groups on %s: %w", link.name, err)
		}
		at := &post{station: s, link: link, searchPort: search}
		l.setPost(at)
		defer l.setPost(nil)
		if l.services != nil {
			l.services.deaf(l.e.clk.Now())
		}
		return l.keepUp(ctx, at)
	})
}

func (l *listener) setPost(at *post) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at, l.health.Listening = at, at != nil
	if at != nil {
		l.health.Err = nil
	}
}

// linkGroups returns the groups to join that the host's own IP stack doesn't take care of.
func (l *listener) linkGroups() linkGroups {
	var g linkGroups
	if l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP] {
		// The nearest bridge, the nearest one that isn't a repeater, and the nearest customer's.
		g.join = append(g.join, macAddr{0x01, 0x80, 0xc2, 0, 0, 0x0e}, macAddr{0x01, 0x80, 0xc2, 0, 0, 0x03}, macAddr{0x01, 0x80, 0xc2, 0, 0, 0})
	}
	if l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP] {
		g.join = append(g.join, macAddr{0x01, 0, 0x0c, 0xcc, 0xcc, 0xcc})
	}
	// Neighbor solicitations go to a group for each address, of which there are too many to join.
	g.all = l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP]
	return g
}

// keepUp does what has to be done while listening: counting lost frames, and asking again for
// the services that would run out.
func (l *listener) keepUp(ctx context.Context, at *post) error {
	const tick = time.Second
	for {
		dropped, err := at.conn.Dropped()
		if err != nil {
			return err
		}
		if dropped > 0 {
			l.count(func(h *ListenHealth) { h.Dropped += uint64(dropped) })
		}
		wait := tick
		if l.services != nil {
			if dropped > 0 {
				l.services.deaf(l.e.clk.Now())
			}
			next, err := l.renew(ctx, at)
			if err != nil {
				return err
			}
			wait = min(max(next, 0), tick)
		}
		if l.requested != nil {
			if err := l.askRequested(ctx, at); err != nil {
				return err
			}
		}
		if err := sleep(ctx, l.e.clk, wait); err != nil {
			return err
		}
	}
}

func (l *listener) count(change func(*ListenHealth)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	change(&l.health)
}

// receive reads one frame and reports it.
func (l *listener) receive(link hostLink, search uint16, frame []byte, at time.Time) {
	l.count(func(h *ListenHealth) { h.Frames++ })
	p := &captured{frame: frame, mac: macAddr(frame[6:])} // the filter has seen the EtherType
	protocol := l.classify(p, search)
	if protocol == envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_UNSPECIFIED {
		return
	}
	reader := parsers[protocol]
	event, malformed, err := reader.read(p)
	if err != nil && !errors.Is(err, reader.ignored) {
		malformed = []string{err.Error()}
	}
	if len(malformed) > 0 {
		l.count(func(h *ListenHealth) {
			h.Malformed++
			h.LastMalformed = fmt.Sprintf("%v from %v: %s", protocol, p.mac, malformed[0])
		})
	}
	if err != nil {
		return
	}
	if m := event.GetMdns().GetMessage(); m != nil {
		if m.Response && !fromLink(link, p) {
			return
		}
		if l.services != nil {
			l.services.heard(at, p.mac, m)
		}
	}
	if l.requested != nil {
		l.requested.heard(event, p.mac, at, func(ip netip.Addr) bool { return l.e.inRange(l.iface.Name, ip) })
	}
	ip, mac, seen := sighting(event)
	if seen {
		if l.requested != nil {
			l.requested.sighted(ip)
		}
		l.sighted(link, ip, mac, at)
		if l.answersEye(link, event, ip, mac) {
			return
		}
	}
	if l.repeats.repeated(event, ip, mac, at) {
		l.count(func(h *ListenHealth) { h.Repeated++ })
		return
	}
	l.report(event, p.mac, at)
}

// classify finds out which protocol a frame is, of those that are listened for.
func (l *listener) classify(p *captured, search uint16) envelopev1.PassiveProtocol {
	const (
		arp  = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP
		lldp = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP
		cdp  = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP
		ndp  = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP
		none = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_UNSPECIFIED
	)
	only := func(protocol envelopev1.PassiveProtocol) envelopev1.PassiveProtocol {
		if l.listen[protocol] {
			return protocol
		}
		return none
	}
	switch kind := uint16(p.frame[12])<<8 | uint16(p.frame[13]); {
	case kind == unix.ETH_P_ARP:
		return only(arp)
	case kind == etherTypeLLDP:
		return only(lldp)
	case kind < 0x0600:
		return only(cdp)
	}
	var ok bool
	p.src, p.dst, p.payload, ok = parseUDP(p.frame)
	if !ok {
		if _, isV6 := parseIPv6(p.frame); isV6 {
			return only(ndp)
		}
		return none
	}
	for _, protocol := range byPort {
		if l.listen[protocol] && parsers[protocol].matches(p.src.Port(), p.dst.Port(), search) {
			return protocol
		}
	}
	return none
}

// byPort are the protocols over UDP. SSDP comes last, because answers to NetBIOS queries come
// to the port that searches are sent from too.
var byPort = []envelopev1.PassiveProtocol{
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP,
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6,
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS,
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS,
	envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP,
}

// fromLink is whether an mDNS response came from this link (RFC 6762, section 11). One that was
// sent to the group did, because routers don't forward that.
func fromLink(link hostLink, p *captured) bool {
	from := p.src.Addr()
	return p.dst.Addr().IsLinkLocalMulticast() || from.IsLinkLocalUnicast() ||
		slices.ContainsFunc(link.addrs, func(a netip.Prefix) bool { return a.Masked().Contains(from) })
}

// report passes on an event that a frame from a MAC has made, unless that MAC or the interface
// has made too many.
//
// What's dropped here leaves no gap marker. That would say that silence means nothing for
// anything that the eye watches, and then one loud device could keep it from ever noticing
// that others are gone.
func (l *listener) report(event *envelopev1.PassiveEvent, from macAddr, at time.Time) {
	cost := 1 + proto.Size(event)/eventSize
	if ok, dropped := l.sources.allow(from, at, cost); !ok {
		l.repeats.unsaid()
		l.count(func(h *ListenHealth) {
			h.TooLoud++
			if dropped >= h.LoudestLost {
				h.Loudest, h.LoudestLost = from.String(), dropped
			}
		})
		return
	}
	if at.Sub(l.second) >= time.Second || at.Before(l.second) {
		l.second, l.inIt = at, 0
	}
	if l.inIt+cost > maxEvents {
		l.repeats.unsaid()
		l.count(func(h *ListenHealth) { h.OverLimit++ })
		return
	}
	l.inIt += cost
	l.emit(event, at)
}

func (l *listener) emit(event *envelopev1.PassiveEvent, at time.Time) {
	event.Interface = &envelopev1.EyeInterface{Name: l.iface.Name}
	if l.iface.AddressSpaceID != "" {
		event.Interface.AddressSpaceId = &l.iface.AddressSpaceID
	}
	if event.ObservedAt == nil {
		event.ObservedAt = timestamppb.New(at)
	}
	l.count(func(h *ListenHealth) { h.Events++ })
	l.e.opts.Events(Event{ConfigVersion: l.version.Load(), Event: event})
}

// sighting returns the pair that an ARP or neighbor discovery event shows, if it shows one. A
// host that only asks for an address, or checks whether it's free, doesn't have it.
func sighting(event *envelopev1.PassiveEvent) (ip netip.Addr, mac macAddr, ok bool) {
	var addr, link []byte
	if a := event.GetArp(); a != nil {
		addr, link = a.SenderIp, a.SenderMac
	}
	if s := event.GetNdp().GetNeighborSolicitation(); s != nil {
		addr, link = event.Source.Ip, s.SourceLinkMac
	}
	if a := event.GetNdp().GetNeighborAdvertisement(); a != nil {
		addr, link = a.TargetIp, a.TargetLinkMac
	}
	ip, valid := netip.AddrFromSlice(addr)
	if !valid || ip.IsUnspecified() || ip.IsMulticast() || len(link) != 6 || !macAddr(link).host() {
		return netip.Addr{}, macAddr{}, false
	}
	return ip, macAddr(link), true
}

// sighted remembers a host that was heard, to look up its name and to probe it from now on.
func (l *listener) sighted(link hostLink, ip netip.Addr, mac macAddr, at time.Time) {
	if ip.Is4() {
		// Anyone can claim any address. The ones that don't belong here have no business in
		// the DNS servers' logs. IPv4 hosts to probe are found by sweeps.
		if slices.ContainsFunc(link.addrs, func(a netip.Prefix) bool { return a.Masked().Contains(ip) }) {
			l.e.names.found(link.name, ip, mac, at)
		}
		return
	}
	l.e.known.heard(link.name, arpPair{ip, mac})
	l.e.names.found(link.name, ip, mac, at)
}

// answersEye is whether an event is the answer to a question of this host, from a pair that
// the eye already knows. The rows of its probes have those, so there's no need to say it
// twice. An answer from another MAC is news.
func (l *listener) answersEye(link hostLink, event *envelopev1.PassiveEvent, ip netip.Addr, mac macAddr) bool {
	own := func(b []byte) bool {
		to, ok := netip.AddrFromSlice(b)
		return ok && slices.ContainsFunc(link.addrs, func(a netip.Prefix) bool { return a.Addr() == to })
	}
	a, na := event.GetArp(), event.GetNdp().GetNeighborAdvertisement()
	switch {
	case a != nil && a.Operation == envelopev1.ArpOperation_ARP_OPERATION_REPLY && own(a.TargetIp):
	case na != nil && na.Solicited:
	default:
		return false
	}
	return l.e.known.has(link.name, arpPair{ip, mac})
}
