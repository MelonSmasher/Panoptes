package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"maps"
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
	// ipv6Settle is how long the eye listens for more replies after each round of probes.
	ipv6Settle = time.Second
	// maxIPv6Rows is how many replies one run reports besides those of the hosts that it knows, and
	// how many known addresses it asks. One host on the link can answer from as many addresses as it
	// likes, and as fast as it likes.
	maxIPv6Rows = 4096
)

const (
	ipv6Header = 40

	icmpv6EchoRequest = 128
	icmpv6EchoReply   = 129
	ndpRA             = 134
	ndpNS             = 135
	ndpNA             = 136
)

var (
	allNodes    = netip.MustParseAddr("ff02::1")
	allNodesMAC = macAddr{0x33, 0x33, 0, 0, 0, 1}
	everyIPv6   = netip.MustParsePrefix("::/0")
)

// appendIPv6 writes an Ethernet frame with an IPv6 packet in it, and fills in the checksum
// that's at offset sum of the payload.
func appendIPv6(b []byte, from, to macAddr, src, dst netip.Addr, proto, hopLimit uint8, payload []byte, sum int) []byte {
	b = append(b, to[:]...)
	b = append(b, from[:]...)
	b = binary.BigEndian.AppendUint16(b, unix.ETH_P_IPV6)
	b = append(b, 0x60, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(payload))) //nolint:gosec // ours are short
	b = append(b, proto, hopLimit)
	b = append(b, src.AsSlice()...)
	b = append(b, dst.AsSlice()...)
	start := len(b)
	b = append(b, payload...)

	pseudo := uint32(len(payload)) + uint32(proto) //nolint:gosec // as above
	for _, a := range [][]byte{src.AsSlice(), dst.AsSlice()} {
		for ; len(a) > 0; a = a[2:] {
			pseudo += uint32(binary.BigEndian.Uint16(a))
		}
	}
	binary.BigEndian.PutUint16(b[start+sum:], checksum(b[start:], pseudo))
	return b
}

// An ipv6Packet is a received IPv6 packet, without any extension headers.
type ipv6Packet struct {
	from     macAddr
	src, dst netip.Addr
	next     uint8
	hopLimit uint8
	payload  []byte
}

func parseIPv6(frame []byte) (ipv6Packet, bool) {
	if len(frame) < ethernetHeader+ipv6Header || binary.BigEndian.Uint16(frame[12:]) != unix.ETH_P_IPV6 {
		return ipv6Packet{}, false
	}
	b := frame[ethernetHeader:]
	size := int(binary.BigEndian.Uint16(b[4:]))
	if b[0]>>4 != 6 || len(b) < ipv6Header+size {
		return ipv6Packet{}, false
	}
	p := ipv6Packet{
		from: macAddr(frame[6:]),
		src:  netip.AddrFrom16([16]byte(b[8:])), dst: netip.AddrFrom16([16]byte(b[24:])),
		next: b[6], hopLimit: b[7],
		payload: b[ipv6Header : ipv6Header+size],
	}
	// An IPv4 address in an IPv6 packet isn't anybody's.
	return p, !p.src.Is4In6() && !p.dst.Is4In6()
}

// ipv6Replies accepts ICMPv6 echo replies and neighbor advertisements.
var ipv6Replies = []bpf.Instruction{
	bpf.LoadAbsolute{Off: 12, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.ETH_P_IPV6, SkipTrue: 6},
	bpf.LoadAbsolute{Off: ethernetHeader + 6, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_ICMPV6, SkipTrue: 4},
	bpf.LoadAbsolute{Off: ethernetHeader + ipv6Header, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: icmpv6EchoReply, SkipTrue: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: ndpNA, SkipTrue: 1},
	bpf.RetConstant{Val: maxFrame},
	bpf.RetConstant{Val: 0},
}

// An echoID is what tells the replies to a run's own echo requests from others.
type echoID [10]byte

func newEchoID() echoID {
	var id echoID
	_, _ = rand.Read(id[:]) // never fails
	return id
}

// echoAll asks every host on the link for an echo reply. Hosts answer from an address that
// suits src, so asking from a global address gets their global addresses.
func (s *station) echoAll(ctx context.Context, src netip.Addr, id echoID, seq uint16) error {
	if err := s.gate.clearGroup(ctx); err != nil {
		return err
	}
	msg := append([]byte{icmpv6EchoRequest, 0, 0, 0}, id[:2]...)
	msg = binary.BigEndian.AppendUint16(msg, seq)
	msg = append(msg, id[2:]...)
	from := macAddr(s.mac)
	return s.send(ctx, appendIPv6(nil, from, allNodesMAC, src, allNodes, unix.IPPROTO_ICMPV6, 1, msg, 2))
}

// solicit asks the host at one MAC whether it still has an address.
func (s *station) solicit(ctx context.Context, src netip.Addr, p arpPair) error {
	if err := s.gate.clear(ctx, p.ip); err != nil {
		return err
	}
	from := macAddr(s.mac)
	msg := append([]byte{ndpNS, 0, 0, 0, 0, 0, 0, 0}, p.ip.AsSlice()...)
	msg = append(append(msg, 1, 1), from[:]...) // the eye's own MAC, so that the host needn't ask
	return s.send(ctx, appendIPv6(nil, from, p.mac, src, p.ip, unix.IPPROTO_ICMPV6, 255, msg, 2))
}

type ipv6Reply struct {
	arpPair
	probe envelopev1.Ipv6Probe
}

// ipv6Answers are the replies of one run, as they come in.
type ipv6Answers struct {
	id       echoID
	own      map[netip.Addr]bool // the addresses that the eye asks from
	excluded addrSet

	mu    sync.Mutex
	asked map[netip.Addr]bool // with a neighbor solicitation
	// known are the pairs that have answered the eye before, or that it has asked now. They count in
	// any case, however many others answer.
	known map[arpPair]bool
	at    map[ipv6Reply]time.Time
	// others is how many replies aren't from known pairs, and perMAC how many of them each MAC has
	// sent.
	others  int
	perMAC  map[macAddr]int
	dropped int // replies over the limits
	voucher
}

func (a *ipv6Answers) receive(frame []byte, at time.Time) {
	p, ok := parseIPv6(frame)
	if !ok || !a.own[p.dst] || p.next != unix.IPPROTO_ICMPV6 || len(p.payload) < 8 {
		return
	}
	msg := p.payload
	r := ipv6Reply{arpPair: arpPair{p.src, p.from}}
	switch msg[0] {
	case icmpv6EchoReply:
		if len(msg) < 16 || [2]byte(msg[4:]) != [2]byte(a.id[:2]) || [8]byte(msg[8:]) != [8]byte(a.id[2:]) {
			return
		}
		r.probe = envelopev1.Ipv6Probe_IPV6_PROBE_MULTICAST_ECHO
	case ndpNA:
		// Any other hop limit means that it came from outside the link.
		if len(msg) < 24 || p.hopLimit != 255 {
			return
		}
		r.probe = envelopev1.Ipv6Probe_IPV6_PROBE_NEIGHBOR_SOLICITATION
		r.ip = netip.AddrFrom16([16]byte(msg[8:]))
		// Target link-layer address. An answer to a unicast solicitation can leave it out.
		for o := msg[24:]; len(o) >= 8 && o[1] > 0 && len(o) >= int(o[1])*8; o = o[int(o[1])*8:] {
			if o[0] == 2 {
				r.mac = macAddr(o[2:])
				break
			}
		}
	}
	if !r.mac.host() || r.ip.Is4In6() || r.ip.IsMulticast() || r.ip.IsUnspecified() || a.own[r.ip] || a.excluded.contains(r.ip) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.probe == envelopev1.Ipv6Probe_IPV6_PROBE_NEIGHBOR_SOLICITATION && !a.asked[r.ip] {
		return
	}
	if a.isMadeUp(r.arpPair, p.from) {
		return
	}
	if _, again := a.at[r]; again {
		a.heard(r.arpPair, p.from, true)
		return
	}
	if !a.known[r.arpPair] {
		if a.others >= maxIPv6Rows || a.perMAC[p.from] >= maxPerMAC {
			a.dropped++
			return
		}
		a.others++
		a.perMAC[p.from]++
	}
	a.at[r] = at
	a.heard(r.arpPair, p.from, false)
}

func (a *ipv6Answers) ask(p arpPair) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked[p.ip], a.known[p] = true, true
}

// answered is whether a pair has answered either probe.
func (a *ipv6Answers) answered(p arpPair) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, echo := a.at[ipv6Reply{p, envelopev1.Ipv6Probe_IPV6_PROBE_MULTICAST_ECHO}]
	_, solicited := a.at[ipv6Reply{p, envelopev1.Ipv6Probe_IPV6_PROBE_NEIGHBOR_SOLICITATION}]
	return echo || solicited
}

// ipv6Probe looks for IPv6 hosts on a link: an echo request to all of them, and then a
// neighbor solicitation to each address that the eye knows and that didn't answer. Each
// probe is sent twice before it's given up.
func (e *Engine) ipv6Probe(ctx context.Context, r *run) error {
	rows := r.snapshot.GetIpv6Probe()
	link, err := e.attached(r.host, r.iface.Name)
	if err != nil {
		return err
	}
	sources := link.ipv6Sources()
	if len(sources) == 0 {
		return interfaceError("interface %s has no IPv6 address", link.name)
	}

	answers := &ipv6Answers{
		id: newEchoID(), own: map[netip.Addr]bool{}, excluded: r.gate.excluded,
		asked: map[netip.Addr]bool{}, at: map[ipv6Reply]time.Time{}, perMAC: map[macAddr]int{},
		known: e.known.haveAnswered(link.name, everyIPv6), voucher: e.known.voucher(link.name),
	}
	for _, src := range sources {
		answers.own[src] = true
	}
	var silent []arpPair
	err = e.onLink(ctx, link, r.gate, ipv6Replies, answers.receive, func(ctx context.Context, s *station) error {
		for seq := range uint16(2) {
			for _, src := range sources {
				if err := s.echoAll(ctx, src, answers.id, seq); err != nil {
					return err
				}
			}
			if err := sleep(ctx, e.clk, ipv6Settle); err != nil {
				return err
			}
		}
		silent = e.known.foremost(link.name, everyIPv6, maxIPv6Rows)
		quiet := func(p arpPair) bool { return answers.answered(p) || r.gate.excluded.contains(p.ip) }
		for range 2 {
			silent = slices.DeleteFunc(silent, quiet)
			if len(silent) == 0 {
				break
			}
			for _, p := range silent {
				answers.ask(p)
				if err := s.solicit(ctx, sources[0], p); err != nil {
					return err
				}
			}
			if err := sleep(ctx, e.clk, ipv6Settle); err != nil {
				return err
			}
		}
		silent = slices.DeleteFunc(silent, quiet)
		return nil
	})

	// Nothing receives any more, so the answers need no lock.
	maps.DeleteFunc(answers.at, func(reply ipv6Reply, _ time.Time) bool { return answers.late(reply.arpPair) })
	answers.note(r)
	for reply, at := range answers.at {
		rows.Rows = append(rows.Rows, &envelopev1.Ipv6ProbeRow{
			Ip: reply.ip.AsSlice(), Mac: bytes.Clone(reply.mac[:]), Probe: reply.probe, RepliedAt: timestamppb.New(at),
		})
		e.known.answered(link.name, reply.arpPair, at)
		if answers.itself[reply.mac] {
			e.known.answeredItself(link.name, reply.arpPair)
		}
		e.names.found(link.name, reply.ip, reply.mac, at)
	}
	slices.SortFunc(rows.Rows, func(a, b *envelopev1.Ipv6ProbeRow) int {
		return cmp.Or(bytes.Compare(a.Ip, b.Ip), bytes.Compare(a.Mac, b.Mac), cmp.Compare(a.Probe, b.Probe))
	})
	if err == nil {
		for _, p := range silent {
			e.known.missed(link.name, p)
		}
	}
	if over := e.known.atLimit(link.name); len(over) > 0 {
		r.note(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, "%s",
			manyAddresses(over, "the eye doesn't ask whether the rest is still there"))
	}
	if answers.dropped > 0 {
		r.note(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL,
			"%d replies from new addresses were left out: one MAC can have %d of them, and all together %d", answers.dropped, maxPerMAC, maxIPv6Rows)
	}
	return err
}

// ipv6Sources returns the interface's own IPv6 addresses to ask from: its link-local one
// first, and one for each other prefix.
func (l hostLink) ipv6Sources() []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Prefix]bool{}
	for _, a := range l.addrs {
		if a.Addr().Is6() && !seen[a.Masked()] {
			seen[a.Masked()] = true
			out = append(out, a.Addr())
		}
	}
	slices.SortStableFunc(out, func(a, b netip.Addr) int {
		rank := func(a netip.Addr) int {
			if a.IsLinkLocalUnicast() {
				return 0
			}
			return 1
		}
		return rank(a) - rank(b)
	})
	return out
}
