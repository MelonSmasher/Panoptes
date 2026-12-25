package collect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

// ErrQuiet means that the config says to only listen there.
var ErrQuiet = errors.New("the eye is only to listen there")

// ErrNotListening means that the eye can't hear the answers right now. Health says why.
var ErrNotListening = errors.New("the eye isn't listening there")

const (
	// browseWait is how long hosts have to say which types of service they have, before the
	// eye asks who has each of them.
	browseWait = time.Second
	// maxServiceTypes is how many types of service are remembered for an interface, and
	// maxTypesPerMAC how many of them can be from the same MAC. One that nobody has named for
	// typeMemory is forgotten.
	maxServiceTypes = 256
	maxTypesPerMAC  = 64
	typeMemory      = 24 * time.Hour
	// maxQuery is how large a query for several names gets. It fits in any network's frames.
	maxQuery = 1200

	allTypes = "_services._dns-sd._udp.local."
)

var (
	mdnsGroup4    = netip.MustParseAddrPort("224.0.0.251:5353")
	mdnsGroup6    = netip.MustParseAddrPort("[ff02::fb]:5353")
	ssdpGroup     = netip.MustParseAddrPort("239.255.255.250:1900")
	ssdpGroup6    = netip.MustParseAddr("ff02::c")
	dhcpv6Servers = netip.MustParseAddr("ff02::1:2")
	everyIPv4     = netip.MustParsePrefix("0.0.0.0/0")
)

// Ask sends one round of light queries on an interface, for the protocols that the eye
// listens for there: it browses mDNS services, searches with SSDP, and asks the hosts it
// knows for their NetBIOS names. The answers arrive as events, and look like any others.
//
// It returns an error if it couldn't send everything.
func (e *Engine) Ask(ctx context.Context, interfaceName string) error {
	l, at, err := e.beginAsking(interfaceName)
	if err != nil {
		return fmt.Errorf("collect: asking on %q: %w", interfaceName, err)
	}
	defer l.work.Done()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.asking = false
	}()

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer context.AfterFunc(l.ctx, func() { cancel(context.Canceled) })()
	err = e.guarded(ctx, cancel, func() error { return l.ask(ctx, at) })
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	if err != nil {
		return fmt.Errorf("collect: asking on %q: %w", interfaceName, err)
	}
	return nil
}

func (e *Engine) beginAsking(interfaceName string) (*listener, *post, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.now == nil {
		return nil, nil, ErrNotConfigured
	}
	i := slices.IndexFunc(e.now.listeners, func(l *listener) bool { return l.iface.Name == interfaceName })
	if i < 0 {
		return nil, nil, ErrNotInConfig
	}
	l := e.now.listeners[i]
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.iface.Quiet:
		return nil, nil, ErrQuiet
	case l.at == nil:
		return nil, nil, ErrNotListening
	case l.asking:
		return nil, nil, ErrBusy
	}
	l.asking = true
	l.work.Add(1)
	return l, l.at, nil
}

func (l *listener) ask(ctx context.Context, at *post) error {
	if l.services != nil {
		all := []*envelopev1.MdnsQuestion{{Name: allTypes, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR}}
		if err := at.askMDNS(ctx, all); err != nil {
			return err
		}
	}
	if l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP] {
		if err := at.searchSSDP(ctx); err != nil {
			return err
		}
	}
	if l.listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS] {
		if err := l.askNames(ctx, at); err != nil {
			return err
		}
	}
	if l.services == nil {
		return nil
	}
	if err := sleep(ctx, l.e.clk, browseWait); err != nil {
		return err
	}
	return at.askMDNS(ctx, l.services.questions())
}

// ownIPv4 returns the address that queries over IPv4 come from.
func (l hostLink) ownIPv4() (netip.Addr, bool) {
	for _, a := range l.addrs {
		if a.Addr().Is4() {
			return a.Addr(), true
		}
	}
	return netip.Addr{}, false
}

// askMDNS sends questions to every mDNS host, over IPv4 and IPv6. They come from the mDNS
// port, although the eye hasn't bound it: from any other, hosts would answer the way they do
// to simple resolvers, with records that expire after 10 seconds.
func (at *post) askMDNS(ctx context.Context, questions []*envelopev1.MdnsQuestion, own ...*limiter) error {
	from := macAddr(at.mac)
	for _, query := range mdnsQueries(questions) {
		if ip, ok := at.link.ownIPv4(); ok {
			if err := at.gate.clearGroup(ctx, own...); err != nil {
				return err
			}
			frame := appendUDP(nil, from, groupMAC(mdnsGroup4.Addr()), netip.AddrPortFrom(ip, portMDNS), mdnsGroup4, 255, query)
			if err := at.send(ctx, frame); err != nil {
				return err
			}
		}
		if ips := at.link.ipv6Sources(); len(ips) > 0 && ips[0].IsLinkLocalUnicast() {
			if err := at.gate.clearGroup(ctx, own...); err != nil {
				return err
			}
			frame := appendUDP(nil, from, groupMAC(mdnsGroup6.Addr()), netip.AddrPortFrom(ips[0], portMDNS), mdnsGroup6, 255, query)
			if err := at.send(ctx, frame); err != nil {
				return err
			}
		}
	}
	return nil
}

// mdnsQueries packs questions into as few packets as they fit in.
func mdnsQueries(questions []*envelopev1.MdnsQuestion) [][]byte {
	var out [][]byte
	var last []byte
	m := new(dns.Msg)
	for _, q := range questions {
		m.Question = append(m.Question, dns.Question{Name: q.Name, Qtype: uint16(q.Type), Qclass: dns.ClassINET}) //nolint:gosec // record types have 16 bits
		b, err := m.Pack()
		if err == nil && len(b) <= maxQuery {
			last = b
			continue
		}
		// It doesn't fit in this packet, so it starts the next one. If it can't be packed at
		// all, it's left out.
		m.Question = m.Question[len(m.Question)-1:]
		alone, err := m.Pack()
		if err != nil || len(alone) > maxQuery {
			m = new(dns.Msg)
			if last != nil {
				_ = m.Unpack(last)
			}
			continue
		}
		if last != nil {
			out = append(out, last)
		}
		last = alone
	}
	if last != nil {
		out = append(out, last)
	}
	return out
}

// searchSSDP asks every UPnP device on the link what it has. Each may wait up to MX seconds, so
// that they don't all answer at once.
func (at *post) searchSSDP(ctx context.Context) error {
	own, ok := at.link.ownIPv4()
	if !ok {
		return nil
	}
	const query = "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 3\r\n" +
		"ST: ssdp:all\r\n\r\n"
	if err := at.gate.clearGroup(ctx); err != nil {
		return err
	}
	return at.send(ctx, appendUDP(nil, macAddr(at.mac), groupMAC(ssdpGroup.Addr()), netip.AddrPortFrom(own, at.searchPort), ssdpGroup, 1, []byte(query)))
}

// askNames asks each IPv4 host that has answered the eye for all of its NetBIOS names.
func (l *listener) askNames(ctx context.Context, at *post) error {
	for _, p := range l.e.known.pairs(at.link.name, everyIPv4) {
		own, err := at.link.addressIn(addrPrefix(p.ip))
		if err != nil || at.gate.excluded.contains(p.ip) {
			continue // it was known under another config
		}
		if err := at.gate.clear(ctx, p.ip); err != nil {
			return err
		}
		frame := appendUDP(nil, macAddr(at.mac), p.mac, netip.AddrPortFrom(own, at.searchPort), netip.AddrPortFrom(p.ip, portNetBIOS), 64, nodeStatusQuery())
		if err := at.send(ctx, frame); err != nil {
			return err
		}
	}
	return nil
}

// nodeStatusQuery is a NetBIOS query for every name that a host has (RFC 1002, 4.2.17).
func nodeStatusQuery() []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(rand.Uint32())) //nolint:gosec // it only has to differ
	b = append(b, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)                    // one question
	b = append(b, 32)
	b = append(b, "CK"+strings.Repeat("A", 30)...) // the name "*", half a byte to a letter
	return append(b, 0, 0, 0x21, 0, 1)
}

// services follows the mDNS services that are announced on an interface. It outlives the
// config, so that a change of the config doesn't lose them.
type services struct {
	mu      sync.Mutex
	tracker *mdns.Tracker
	types   map[string]serviceType // that hosts have named, by mdns.Key
	// missed is the last time that an answer may have been missed.
	missed time.Time
}

type serviceType struct {
	name string
	from macAddr   // who named it first
	at   time.Time // when somebody did last
}

// servicesOn returns the services of an interface, as long as it's in the same address space.
func (e *Engine) servicesOn(iface Interface) *services {
	key := iface.AddressSpaceID + "/" + iface.Name
	if e.services[key] == nil {
		e.services[key] = &services{tracker: mdns.NewTracker(), types: map[string]serviceType{}}
	}
	return e.services[key]
}

func (s *services) heard(at time.Time, from macAddr, m *envelopev1.MdnsMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tracker.HeardFrom(at, string(from[:]), m)
	for _, r := range mdns.Claims(m) {
		if r.GetPtr() == "" || r.TtlSeconds == 0 || mdns.Key(r.Name) != allTypes {
			continue
		}
		key := mdns.Key(r.GetPtr())
		t, known := s.types[key]
		if !known {
			if t = (serviceType{name: r.GetPtr(), from: from}); !s.roomFor(from, at) {
				continue
			}
		}
		t.at = at
		s.types[key] = t
	}
}

// roomFor is whether a MAC can name another type of service.
func (s *services) roomFor(from macAddr, at time.Time) bool {
	own := 0
	for _, t := range s.types {
		if t.from == from {
			own++
		}
	}
	if own >= maxTypesPerMAC {
		return false
	}
	if len(s.types) >= maxServiceTypes {
		maps.DeleteFunc(s.types, func(_ string, t serviceType) bool { return at.Sub(t.at) > typeMemory })
	}
	return len(s.types) < maxServiceTypes
}

// deaf notes that something may have been missed until now.
func (s *services) deaf(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.missed = now
}

// questions returns who to ask for: the hosts with each type of service that's known.
func (s *services) questions() []*envelopev1.MdnsQuestion {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*envelopev1.MdnsQuestion
	for _, t := range s.types {
		out = append(out, &envelopev1.MdnsQuestion{Name: t.name, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR})
	}
	slices.SortFunc(out, func(a, b *envelopev1.MdnsQuestion) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// renewalShare is the part of an interface's rate that renew may use: a tenth. What it asks, and when, is up
// to whoever announces services, and nobody is to decide how much the eye sends.
const renewalShare = 10

// renew asks again for the services whose records are about to run out, and reports the ones
// that nobody answered for. It returns how long until there's more to do.
func (l *listener) renew(ctx context.Context, at *post) (time.Duration, error) {
	s, now := l.services, l.e.clk.Now()
	s.mu.Lock()
	due := s.tracker.Advance(now)
	missed := s.missed
	untracked, of := s.tracker.Refused(), s.tracker.RefusedOf()
	s.mu.Unlock()
	l.count(func(h *ListenHealth) {
		if h.Untracked = untracked; len(of) == len(macAddr{}) {
			h.UntrackedOf = macAddr([]byte(of)).String()
		}
	})

	for _, event := range due.Unanswered {
		// Silence only means something if every answer would have been heard.
		if asked := event.GetMdns().GetUnanswered().GetQueriedAt(); len(asked) > 0 && missed.Before(asked[0].AsTime()) {
			l.emit(event, now)
		}
	}
	if len(due.Ask) > 0 {
		if err := at.askMDNS(ctx, due.Ask, l.renewals); err != nil {
			s.deaf(l.e.clk.Now()) // nobody was asked
			return 0, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next, ok := s.tracker.Next()
	if !ok {
		return time.Hour, nil
	}
	return next.Sub(l.e.clk.Now()), nil
}

// joinHostGroups joins the IP multicast groups of the protocols that are listened for, so
// that switches keep delivering them. It also takes a UDP port to search from. release gives
// everything back.
//
// Nothing is read from these sockets. What comes in is captured like everything else.
func joinHostGroups(link hostLink, listen protocols) (port uint16, release func(), err error) {
	var groups4, groups6 []netip.Addr
	if listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS] {
		groups4, groups6 = append(groups4, mdnsGroup4.Addr()), append(groups6, mdnsGroup6.Addr())
	}
	if listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP] {
		groups4, groups6 = append(groups4, ssdpGroup.Addr()), append(groups6, ssdpGroup6)
	}
	if listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6] {
		groups6 = append(groups6, dhcpv6Servers)
	}
	var conns []*net.UDPConn
	release = func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	defer func() {
		if err != nil {
			release()
		}
	}()
	ifi := &net.Interface{Index: link.index, Name: link.name}

	c4, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return 0, nil, err
	}
	conns = append(conns, c4)
	_ = c4.SetReadBuffer(1) // the least there is
	for _, g := range groups4 {
		if err := ipv4.NewPacketConn(c4).JoinGroup(ifi, &net.UDPAddr{IP: g.AsSlice()}); err != nil {
			return 0, nil, fmt.Errorf("%v: %w", g, err)
		}
	}
	if len(link.ipv6Sources()) > 0 && len(groups6) > 0 {
		c6, err := net.ListenUDP("udp6", nil)
		if err != nil {
			return 0, nil, err
		}
		conns = append(conns, c6)
		_ = c6.SetReadBuffer(1)
		for _, g := range groups6 {
			if err := ipv6.NewPacketConn(c6).JoinGroup(ifi, &net.UDPAddr{IP: g.AsSlice()}); err != nil {
				return 0, nil, fmt.Errorf("%v: %w", g, err)
			}
		}
	}
	return c4.LocalAddr().(*net.UDPAddr).AddrPort().Port(), release, nil
}
