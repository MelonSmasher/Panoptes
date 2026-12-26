package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// DefaultLookupRate is how many DNS queries a second all reverse lookups together send,
// unless the config says otherwise.
const DefaultLookupRate = 50

// DefaultNamesGoodFor is how long a name is good for, unless the config says otherwise. After
// that, the address is asked about again.
const DefaultNamesGoodFor = 24 * time.Hour

const (
	// foundWithin is how recently an address has to have been found to be asked about at all.
	foundWithin = 24 * time.Hour
	// maxFound is how many addresses are remembered for each interface, and maxIPv6Found how many of
	// them can be IPv6 ones. Anyone on a link can make them up, so one that's new has to wait for
	// room, and maxPerMAC holds here too. Those of routed ranges have answered a sweep.
	maxFound     = 1 << 17
	maxIPv6Found = maxIPv6Known

	// queryWait is how long a DNS server has to answer, and queryRounds is how often each
	// server is asked.
	queryWait   = 2 * time.Second
	queryRounds = 2
	// lookupWorkers is how many addresses one run asks about at the same time.
	lookupWorkers = 16
	// deadServers is how many addresses in a row can go without any answer from any server
	// before the run looks whether there's still a server, and gives up if there isn't. Whoever
	// makes up addresses can choose ones that a server never gets an answer about.
	deadServers = 32
	// aliveName is what it asks for then. Every resolver knows it by itself (RFC 6303).
	aliveName = "1.0.0.127.in-addr.arpa."
	// maxLookups and maxNameBytes are how many addresses one run asks about, and about how much the
	// names can take up that it finds. The rest is for the next run.
	maxLookups   = 2048
	maxNameBytes = 4 << 20
	// failedWait is how long an address isn't asked about after its second failed lookup in a row. It
	// doubles with each one after that.
	failedWait = 5 * time.Minute
	// maxNames is how many names one address can have. A list that's cut short would replace
	// a good one, so a longer one counts as failed.
	maxNames = 256
)

// foundAddrs remembers which addresses were found, for reverse DNS. Like knownHosts, it's
// only in memory.
type foundAddrs struct {
	mu     sync.Mutex
	places map[string]*foundPlace // by interface name or routedPlace
}

type foundPlace struct {
	addrs map[netip.Addr]*foundAddr
	ipv6  map[macAddr]int // how many IPv6 addresses each MAC has
	all6  int
	over  map[macAddr]bool // the MACs that there was no room for another one of, since the last look
}

// atLimit returns the MACs with more IPv6 addresses than there's room for since it was last called,
// in order.
func (f *foundAddrs) atLimit(place string) []macAddr {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.places[place]
	if p == nil {
		return nil
	}
	defer func() { p.over = nil }()
	return sortedMACs(p.over)
}

type foundAddr struct {
	mac    macAddr   // zero if it was found without one
	first  time.Time // when it was found first, and last
	at     time.Time
	asked  time.Time // zero if its name has to be looked up at the next chance
	failed int       // lookups in a row
	retry  time.Time // not before that
}

func newFoundAddrs() *foundAddrs { return &foundAddrs{places: map[string]*foundPlace{}} }

// routedPlace is where the addresses of routed ranges are kept. An interface can't have
// that name.
func routedPlace(addressSpaceID string) string { return "/" + addressSpaceID }

// found notes that an address is in use. One that has a new MAC since its last lookup is
// probably another host, so it's looked up again.
func (f *foundAddrs) found(place string, ip netip.Addr, mac macAddr, at time.Time) {
	if ip.IsLinkLocalUnicast() {
		return // it means nothing off the link, so no DNS server knows it
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.places[place]
	if p == nil {
		p = &foundPlace{addrs: map[netip.Addr]*foundAddr{}, ipv6: map[macAddr]int{}}
		f.places[place] = p
	}
	a := p.addrs[ip]
	if a == nil {
		if mac != (macAddr{}) && ip.Is6() && p.ipv6[mac] >= maxPerMAC {
			if p.over == nil {
				p.over = map[macAddr]bool{}
			}
			p.over[mac] = true
			return
		}
		if mac != (macAddr{}) && (len(p.addrs) >= maxFound || ip.Is6() && p.all6 >= maxIPv6Found) {
			return
		}
		p.addrs[ip] = &foundAddr{mac: mac, first: at, at: at}
		p.count(ip, mac, 1)
		return
	}
	if at.Before(a.at) {
		return
	}
	if a.mac != mac && mac != (macAddr{}) {
		if a.mac != (macAddr{}) {
			a.asked, a.failed, a.retry = time.Time{}, 0, time.Time{}
		}
		p.count(ip, a.mac, -1)
		p.count(ip, mac, 1)
		a.mac = mac
	}
	a.at = at
}

// count notes that a MAC has more or fewer IPv6 addresses.
func (p *foundPlace) count(ip netip.Addr, mac macAddr, by int) {
	if !ip.Is6() {
		return
	}
	p.all6 += by
	if p.ipv6[mac] += by; p.ipv6[mac] == 0 {
		delete(p.ipv6, mac)
	}
}

// due returns the addresses that need a lookup now. A name is good for goodFor. IPv4 comes first,
// because a link only has so many of those addresses. Then it's those whose lookups haven't failed,
// and then those that were found first, so that nobody can push in.
func (f *foundAddrs) due(place string, now time.Time, goodFor time.Duration, wanted func(netip.Addr) bool) []netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.places[place]
	if p == nil {
		return nil
	}
	var out []netip.Addr
	for ip, a := range p.addrs {
		if now.Sub(a.at) > foundWithin {
			p.count(ip, a.mac, -1)
			delete(p.addrs, ip)
			continue
		}
		if (a.asked.IsZero() || now.Sub(a.asked) >= goodFor) && !now.Before(a.retry) && wanted(ip) {
			out = append(out, ip)
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int {
		a, b := p.addrs[x], p.addrs[y]
		return cmp.Or(cmp.Compare(x.BitLen(), y.BitLen()), cmp.Compare(a.failed, b.failed), a.first.Compare(b.first), x.Compare(y))
	})
	return out
}

// macOf returns the MAC that an address was last found with.
func (f *foundAddrs) macOf(place string, ip netip.Addr) macAddr {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a := f.get(place, ip); a != nil {
		return a.mac
	}
	return macAddr{}
}

// get returns what's known of an address. The caller holds mu.
func (f *foundAddrs) get(place string, ip netip.Addr) *foundAddr {
	if p := f.places[place]; p != nil {
		return p.addrs[ip]
	}
	return nil
}

// lookedUp notes that the server has answered about an address, while it was at mac.
func (f *foundAddrs) lookedUp(place string, ip netip.Addr, mac macAddr, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a := f.get(place, ip); a != nil && a.mac == mac {
		a.asked, a.failed, a.retry = at, 0, time.Time{}
	}
}

// failed notes that there was no answer about an address that's any use. It's asked about again at
// the next chance, and then less and less often, until it's as often as the others.
func (f *foundAddrs) failed(place string, ip netip.Addr, mac macAddr, at time.Time, goodFor time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.get(place, ip)
	if a == nil || a.mac != mac {
		return
	}
	if a.failed++; a.failed > 1 {
		a.retry = at.Add(min(failedWait<<min(a.failed-2, 10), goodFor))
	}
}

// reverseDNS looks up the names of the addresses that the eye has found in a range, or on an
// interface and in no range. It asks about new ones, and about the others once a day. If there are
// too many for one run, the result says that there are more.
func (e *Engine) reverseDNS(ctx context.Context, r *run) error {
	place, wanted := r.lookupTarget()
	goodFor := cmp.Or(r.rng.NamesGoodFor, DefaultNamesGoodFor)
	if r.job.Interface != "" {
		goodFor = cmp.Or(r.iface.NamesGoodFor, DefaultNamesGoodFor)
	}
	due := e.names.due(place, r.started, goodFor, func(ip netip.Addr) bool {
		return wanted(ip) && !r.gate.excluded.contains(ip)
	})
	if over := e.names.atLimit(place); r.job.Interface != "" && len(over) > 0 {
		r.note(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, "%s",
			manyAddresses(over, "the names of the rest aren't looked up"))
	}
	if len(due) == 0 {
		return nil
	}
	if len(due) > maxLookups {
		due, r.more = due[:maxLookups], true
	}
	servers := r.rng.Resolvers
	if len(servers) == 0 {
		var err error
		if servers, err = e.resolvers(); err != nil {
			return err
		}
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	rows := r.snapshot.GetReverseDns()
	var mu sync.Mutex
	silent, size := 0, 0
	next := make(chan netip.Addr)
	var workers sync.WaitGroup
	for range min(lookupWorkers, len(due)) {
		workers.Go(func() {
			for ip := range next {
				mac := e.names.macOf(place, ip)
				names, outcome, err := e.lookup(ctx, r, servers, ip)
				if ctx.Err() != nil {
					continue // it was cut short, which says nothing about the server
				}
				at := e.clk.Now()
				if outcome != envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_FAILED {
					e.names.lookedUp(place, ip, mac, at)
				} else {
					e.names.failed(place, ip, mac, at, goodFor)
				}
				mu.Lock()
				rows.Rows = append(rows.Rows, &envelopev1.ReverseDnsRow{
					Ip: ip.AsSlice(), LookedUpAt: timestamppb.New(at), Outcome: outcome, Names: names,
				})
				for _, name := range names {
					size += len(name)
				}
				if errors.Is(err, errNoServer) {
					silent++
				} else {
					silent = 0
				}
				look := silent == deadServers
				if look {
					silent = 0
				}
				mu.Unlock()
				if look && !e.anyServer(ctx, r, servers) && ctx.Err() == nil {
					cancel(&runError{
						code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT,
						msg:  fmt.Sprintf("the DNS servers %v don't answer: %v", servers, err),
					})
				}
			}
		})
	}
	for _, ip := range due {
		mu.Lock()
		full := size >= maxNameBytes
		mu.Unlock()
		if full {
			r.more = true
			break
		}
		select {
		case next <- ip:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(next)
	workers.Wait()
	slices.SortFunc(rows.Rows, func(a, b *envelopev1.ReverseDnsRow) int {
		x, _ := netip.AddrFromSlice(a.Ip)
		y, _ := netip.AddrFromSlice(b.Ip)
		return x.Compare(y)
	})
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return nil
}

// anyServer is whether one of the servers says anything at all.
func (e *Engine) anyServer(ctx context.Context, r *run, servers []netip.AddrPort) bool {
	for range queryRounds {
		for _, server := range servers {
			if _, err := e.query(ctx, r, server, aliveName); err == nil || errors.Is(err, errBadAnswer) {
				return true
			}
		}
	}
	return false
}

// lookupTarget returns where the run's addresses are remembered, and which of them it's about.
func (r *run) lookupTarget() (place string, wanted func(netip.Addr) bool) {
	if r.job.Range != "" {
		place = r.rng.Interface
		if r.rng.routed() {
			place = routedPlace(r.rng.AddressSpaceID)
		}
		return place, r.rng.Prefix.Contains
	}
	return r.iface.Name, func(ip netip.Addr) bool {
		return !slices.ContainsFunc(r.cfg.Ranges, func(rng Range) bool {
			return rng.AddressSpaceID == r.iface.AddressSpaceID && rng.Prefix.Contains(ip)
		})
	}
}

var (
	// errNoServer means that no DNS server gave any answer at all.
	errNoServer = errors.New("no answer")
	// errBadAnswer means that a server did, and that it's no use.
	errBadAnswer = errors.New("unusable answer")
)

// lookup asks the servers for the names of an address, one after the other, until one gives
// a usable answer.
func (e *Engine) lookup(ctx context.Context, r *run, servers []netip.AddrPort, ip netip.Addr) ([]string, envelopev1.ReverseDnsOutcome, error) {
	const failed = envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_FAILED
	arpa, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return nil, failed, err
	}
	var silent, useless error // the last of each
	for range queryRounds {
		for _, server := range servers {
			names, err := e.query(ctx, r, server, arpa)
			switch {
			case ctx.Err() != nil:
				return nil, failed, context.Cause(ctx)
			case errors.Is(err, errBadAnswer):
				useless = err
			case err != nil:
				silent = err
			case len(names) == 0:
				return nil, envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NO_NAME, nil
			default:
				return names, envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES, nil
			}
		}
	}
	if useless != nil {
		return nil, failed, useless
	}
	return nil, failed, fmt.Errorf("%w: %w", errNoServer, silent)
}

// query asks one server over UDP, and again over TCP if the answer didn't fit.
func (e *Engine) query(ctx context.Context, r *run, server netip.AddrPort, arpa string) ([]string, error) {
	q := new(dns.Msg)
	q.SetQuestion(arpa, dns.TypePTR)
	q.SetEdns0(1232, false) // fits in every network's packets
	ask := func(network string) (*dns.Msg, error) {
		q.Id = uint16(rand.Uint32()) //nolint:gosec // the source port is random too, and the server is a resolver nearby
		if err := waitFor(ctx, questions, r.lookups...); err != nil {
			return nil, err
		}
		return e.exchange(ctx, network, server, q)
	}
	answer, err := ask("udp")
	if err == nil && answer.Truncated {
		if answer, err = ask("tcp"); err != nil {
			return nil, fmt.Errorf("%w: it was cut short, and over TCP: %w", errBadAnswer, err)
		}
	}
	if err != nil {
		return nil, err
	}
	names, err := reverseNames(answer)
	if err != nil {
		return nil, fmt.Errorf("%w from %v: %w", errBadAnswer, server, err)
	}
	return names, nil
}

// reverseNames returns the names in an answer. An error means that it isn't a whole answer
// from someone who knows. No names and no error means that the address has none.
func reverseNames(m *dns.Msg) ([]string, error) {
	switch {
	case m.Truncated:
		return nil, errors.New("the answer was cut short")
	case m.Rcode == dns.RcodeNameError:
		return nil, nil
	case m.Rcode != dns.RcodeSuccess:
		return nil, fmt.Errorf("the server said %s", dns.RcodeToString[m.Rcode])
	}
	var names []string
	for _, rr := range m.Answer {
		// Whoever's name it is: a provider can delegate a part of a zone with a CNAME.
		ptr, ok := rr.(*dns.PTR)
		if !ok || ptr.Hdr.Class != dns.ClassINET || slices.Contains(names, ptr.Ptr) {
			continue
		}
		if ptr.Ptr == "" {
			return nil, errors.New("a record has no name in it")
		}
		names = append(names, ptr.Ptr)
	}
	switch {
	case len(names) > maxNames:
		return nil, fmt.Errorf("the address has more than %d names", maxNames)
	case len(names) == 0 && !m.Authoritative && !m.RecursionAvailable:
		return nil, errors.New("the server only knows who to ask")
	}
	return slices.DeleteFunc(names, identity.Nobodys), nil
}

// exchangeDNS sends one query to a server and waits for its answer.
func (e *Engine) exchangeDNS(ctx context.Context, network string, server netip.AddrPort, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer e.clk.AfterFunc(queryWait, func() { cancel(context.DeadlineExceeded) })()
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })()

	c := &dns.Conn{Conn: conn, UDPSize: dns.MaxMsgSize}
	if err := c.WriteMsg(q); err != nil {
		return nil, err
	}
	for {
		var header dns.Header
		packet, err := c.ReadMsgHeader(&header)
		if err != nil {
			if network == "udp" && len(packet) == 0 && !isNetError(err) {
				continue // too short to be DNS
			}
			return nil, err
		}
		answer := new(dns.Msg)
		err = answer.Unpack(packet)
		// Unpack doesn't mind if there are fewer records than the header says.
		if err == nil && len(answer.Answer) != int(header.Ancount) {
			err = fmt.Errorf("it has %d records, and says %d", len(answer.Answer), header.Ancount)
		}
		switch {
		case !isAnswerTo(answer, q):
			if network == "tcp" {
				return nil, fmt.Errorf("%w: it's to something else", errBadAnswer)
			}
			// It can be anybody's packet. The answer may still come.
		case err != nil:
			return nil, fmt.Errorf("%w: %w", errBadAnswer, err)
		default:
			return answer, nil
		}
	}
}

func isNetError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr)
}

func isAnswerTo(answer, q *dns.Msg) bool {
	return answer.Response && answer.Id == q.Id && len(answer.Question) == 1 &&
		dns.IsSubDomain(q.Question[0].Name, answer.Question[0].Name) && dns.IsSubDomain(answer.Question[0].Name, q.Question[0].Name) &&
		answer.Question[0].Qtype == q.Question[0].Qtype
}

// hostResolvers returns the DNS servers that the host itself uses.
func hostResolvers() ([]netip.AddrPort, error) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("finding the host's DNS servers: %w", err)
	}
	port, err := strconv.ParseUint(cfg.Port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("finding the host's DNS servers: %w", err)
	}
	var out []netip.AddrPort
	for _, s := range cfg.Servers {
		if ip, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(ip, uint16(port)))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the host has no DNS server")
	}
	return out, nil
}
