package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// arpSettle is how long the eye listens for more replies after its last request. A host
	// that has to wake up its Wi-Fi radio takes a few hundred milliseconds.
	arpSettle = time.Second

	// maxMACsPerIP is how many MACs one run reports for an address. Anyone on the link can
	// answer with as many as they like.
	maxMACsPerIP = 8
	// maxExtraMACs is how many MACs one run reports in all, besides the first one of each address.
	maxExtraMACs = 4096

	ethernetHeader = 14
	arpFrame       = ethernetHeader + 28
)

type macAddr [6]byte

var (
	broadcastMAC = macAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	arpFixed     = []byte{0, 1, 8, 0, 6, 4} // Ethernet, IPv4, and the lengths of both addresses
)

// host is whether it can be the address of one interface: not a group, and not all zeros.
func (m macAddr) host() bool { return m[0]&1 == 0 && m != macAddr{} }

func (m macAddr) String() string { return net.HardwareAddr(m[:]).String() }

// An arpPacket is the payload of an ARP packet for Ethernet and IPv4.
type arpPacket struct {
	op                   uint16
	senderMAC, targetMAC macAddr
	senderIP, targetIP   netip.Addr
}

const (
	arpRequest = 1
	arpReply   = 2
)

// parseARP reads an Ethernet frame with an ARP packet for Ethernet and IPv4 in it.
func parseARP(frame []byte) (arpPacket, bool) {
	if len(frame) < arpFrame || binary.BigEndian.Uint16(frame[12:]) != unix.ETH_P_ARP ||
		!bytes.Equal(frame[14:20], arpFixed) {
		return arpPacket{}, false
	}
	b := frame[20:]
	return arpPacket{
		op:        binary.BigEndian.Uint16(b),
		senderMAC: macAddr(b[2:]),
		senderIP:  netip.AddrFrom4([4]byte(b[8:])),
		targetMAC: macAddr(b[12:]),
		targetIP:  netip.AddrFrom4([4]byte(b[18:])),
	}, true
}

// appendARP writes the Ethernet frame that takes p from one MAC to another.
func appendARP(b []byte, from, to macAddr, p arpPacket) []byte {
	b = append(b, to[:]...)
	b = append(b, from[:]...)
	b = binary.BigEndian.AppendUint16(b, unix.ETH_P_ARP)
	b = append(b, arpFixed...)
	b = binary.BigEndian.AppendUint16(b, p.op)
	b = append(b, p.senderMAC[:]...)
	b = append(b, p.senderIP.AsSlice()...)
	b = append(b, p.targetMAC[:]...)
	return append(b, p.targetIP.AsSlice()...)
}

// arpReplies accepts ARP replies.
var arpReplies = []bpf.Instruction{
	bpf.LoadAbsolute{Off: 12, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.ETH_P_ARP, SkipTrue: 3},
	bpf.LoadAbsolute{Off: 20, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: arpReply, SkipTrue: 1},
	bpf.RetConstant{Val: maxFrame},
	bpf.RetConstant{Val: 0},
}

// askARP asks who has an address: everyone on the link, or only the host with one MAC. own
// is the eye's own address in that subnet.
func (s *station) askARP(ctx context.Context, own, ip netip.Addr, to macAddr) error {
	if err := s.gate.clear(ctx, ip); err != nil {
		return err
	}
	from := macAddr(s.mac)
	return s.send(ctx, appendARP(nil, from, to, arpPacket{op: arpRequest, senderMAC: from, senderIP: own, targetIP: ip}))
}

// An arpPair is a claim that a MAC has an address. IPv6 has them too, by another protocol.
type arpPair struct {
	ip  netip.Addr
	mac macAddr
}

func (p arpPair) compare(q arpPair) int {
	return cmp.Or(p.ip.Compare(q.ip), bytes.Compare(p.mac[:], q.mac[:]))
}

// arpAnswers are the replies of one run, as they come in.
type arpAnswers struct {
	own    netip.Addr
	wanted func(arpPair) bool // whether the run asked for it. Called with mu held.
	// known are the pairs that have answered before. They count in any case, however many others
	// answer for their addresses.
	known map[arpPair]bool

	mu      sync.Mutex
	asked   map[netip.Addr]bool
	at      map[arpPair]time.Time // the first reply of each pair
	perIP   map[netip.Addr]int
	extra   int // pairs besides the first one of each address
	dropped int // pairs over the limits
	voucher
}

func newARPAnswers(own netip.Addr) *arpAnswers {
	return &arpAnswers{
		own:   own,
		asked: map[netip.Addr]bool{},
		at:    map[arpPair]time.Time{},
		perIP: map[netip.Addr]int{},

		voucher: newVoucher(),
	}
}

// ask notes that the run is about to ask for an address. A reply only counts after that:
// anything earlier answers someone else, and passive capture reports it.
func (a *arpAnswers) ask(ip netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked[ip] = true
}

func (a *arpAnswers) receive(frame []byte, at time.Time) {
	p, ok := parseARP(frame)
	if !ok || p.op != arpReply || p.targetIP != a.own || !p.senderMAC.host() {
		return
	}
	pair, from := arpPair{p.senderIP, p.senderMAC}, macAddr(frame[6:])
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.asked[pair.ip] || a.wanted != nil && !a.wanted(pair) || a.isMadeUp(pair, from) {
		return
	}
	if _, again := a.at[pair]; again {
		a.heard(pair, from, true)
		return
	}
	others := a.perIP[pair.ip]
	if !a.known[pair] && (others >= maxMACsPerIP || others > 0 && a.extra >= maxExtraMACs) {
		a.dropped++
		return
	}
	if others > 0 {
		a.extra++
	}
	a.perIP[pair.ip]++
	a.at[pair] = at
	a.heard(pair, from, false)
}

// finish takes out what turned out to be made up, once all answers are in.
func (a *arpAnswers) finish(r *run) {
	maps.DeleteFunc(a.at, func(p arpPair, _ time.Time) bool { return a.late(p) })
	a.note(r)
}

// silent is whether an address was asked for and hasn't answered.
func (a *arpAnswers) silent(ip netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked[ip] && a.perIP[ip] == 0
}

func (a *arpAnswers) pairAnswered(p arpPair) (time.Time, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	at, ok := a.at[p]
	return at, ok
}

// arpSweep asks for every address of an attached range by broadcast. An address where the
// eye has found a host before gets a second request if it's silent, because one lost packet
// shouldn't make a host look gone.
func (e *Engine) arpSweep(ctx context.Context, r *run) error {
	rows := r.snapshot.GetArpSweep()
	link, own, err := e.attachedRange(r)
	if err != nil {
		return err
	}

	answers := newARPAnswers(own)
	answers.known, answers.voucher = e.known.haveAnswered(link.name, r.rng.Prefix), e.known.voucher(link.name)
	ask := func(ctx context.Context, s *station, ip netip.Addr) error {
		if r.gate.excluded.contains(ip) {
			return nil
		}
		answers.ask(ip)
		return s.askARP(ctx, own, ip, broadcastMAC)
	}
	err = e.onLink(ctx, link, r.gate, arpReplies, answers.receive, func(ctx context.Context, s *station) error {
		for ip := range hosts(r.rng.Prefix) {
			if err := ask(ctx, s, ip); err != nil {
				return err
			}
		}
		if err := sleep(ctx, e.clk, arpSettle); err != nil {
			return err
		}
		again := false
		var last netip.Addr
		for _, p := range e.known.pairs(link.name, r.rng.Prefix) {
			// It may know the range's network address, from a wider range where that's a host.
			if p.ip == last || !answers.silent(p.ip) {
				continue
			}
			again, last = true, p.ip
			if err := ask(ctx, s, p.ip); err != nil {
				return err
			}
		}
		if !again {
			return nil
		}
		return sleep(ctx, e.clk, arpSettle)
	})

	// Nothing receives any more, so the answers need no lock.
	answers.finish(r)
	for pair, at := range answers.at {
		rows.Rows = append(rows.Rows, &envelopev1.ArpSweepRow{
			Ip: pair.ip.AsSlice(), Mac: bytes.Clone(pair.mac[:]), RepliedAt: timestamppb.New(at),
		})
		e.known.answered(link.name, pair, at)
		if answers.itself[pair.mac] {
			e.known.answeredItself(link.name, pair)
		}
		e.names.found(link.name, pair.ip, pair.mac, at)
	}
	if err == nil {
		for _, p := range e.known.pairs(link.name, r.rng.Prefix) {
			if answers.silent(p.ip) {
				e.known.missed(link.name, p)
			}
		}
	}
	slices.SortFunc(rows.Rows, func(a, b *envelopev1.ArpSweepRow) int {
		return cmp.Or(bytes.Compare(a.Ip, b.Ip), bytes.Compare(a.Mac, b.Mac))
	})
	if answers.dropped > 0 {
		r.note(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL,
			"%d replies were left out, because more than %d MACs answered for the same address, or for many addresses more than one did", answers.dropped, maxMACsPerIP)
	}
	return err
}

// arpRefresh asks the hosts that the eye already knows in a range, each at its own MAC, so
// that the rest of the link isn't bothered. A silent one is asked twice.
func (e *Engine) arpRefresh(ctx context.Context, r *run) error {
	rows := r.snapshot.GetArpRefresh()
	link, own, err := e.attachedRange(r)
	if err != nil {
		return err
	}

	pairs := slices.DeleteFunc(e.known.pairs(link.name, r.rng.Prefix), func(p arpPair) bool {
		return r.gate.excluded.contains(p.ip)
	})
	known := make(map[arpPair]bool, len(pairs))
	for _, p := range pairs {
		known[p] = true
	}
	answers := newARPAnswers(own)
	answers.voucher = e.known.voucher(link.name)
	// Another MAC that answers isn't one of the pairs. Passive capture reports it.
	answers.wanted = func(p arpPair) bool { return known[p] }
	var probed []arpPair
	err = e.onLink(ctx, link, r.gate, arpReplies, answers.receive, func(ctx context.Context, s *station) error {
		if len(pairs) == 0 {
			return nil
		}
		for _, p := range pairs {
			answers.ask(p.ip)
			if err := s.askARP(ctx, own, p.ip, p.mac); err != nil {
				return err
			}
			probed = append(probed, p)
		}
		if err := sleep(ctx, e.clk, arpSettle); err != nil {
			return err
		}
		again := false
		for _, p := range probed {
			if _, ok := answers.pairAnswered(p); ok {
				continue
			}
			again = true
			if err := s.askARP(ctx, own, p.ip, p.mac); err != nil {
				return err
			}
		}
		if !again {
			return nil
		}
		return sleep(ctx, e.clk, arpSettle)
	})

	answers.finish(r)
	for _, p := range probed {
		row := &envelopev1.ArpRefreshRow{Ip: p.ip.AsSlice(), Mac: bytes.Clone(p.mac[:])}
		if at, ok := answers.at[p]; ok {
			row.RepliedAt = timestamppb.New(at)
			e.known.answered(link.name, p, at)
			e.names.found(link.name, p.ip, p.mac, at)
		} else if err == nil {
			e.known.missed(link.name, p)
		}
		rows.Rows = append(rows.Rows, row)
	}
	return err
}

// attachedRange finds the interface that a run's range is on, and the eye's own address
// there. If either isn't right, the run fails: it never tries to reach the range another way.
func (e *Engine) attachedRange(r *run) (hostLink, netip.Addr, error) {
	if !r.rng.Prefix.Addr().Is4() {
		return hostLink{}, netip.Addr{}, &runError{
			code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED,
			msg:  "ARP is only for IPv4 ranges",
		}
	}
	link, err := e.attached(r.host, r.rng.Interface)
	if err != nil {
		return hostLink{}, netip.Addr{}, err
	}
	if n, bridge, ok := r.host.amongContainers(r.rng.Prefix); ok && n.Bits() <= r.rng.Prefix.Bits() {
		return hostLink{}, netip.Addr{}, interfaceError("all of %v is in %v, a network of containers on the eye's own host (%s), so nothing is sent there. %s", r.rng.Prefix, n, bridge, freeIt)
	}
	r.noteContainers(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE)
	own, err := link.addressIn(r.rng.Prefix)
	return link, own, err
}
