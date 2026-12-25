package collect

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// An ipv6Host answers echo requests to all nodes, and neighbor solicitations, on a wire.
type ipv6Host struct {
	mac       macAddr
	addrs     []netip.Addr
	delay     time.Duration
	deafEcho  int  // how many echo requests it misses first
	deafNS    int  // how many neighbor solicitations it misses first
	omitsLLA  bool // whether it leaves its MAC out of advertisements
	notOnLink bool // whether its advertisements have been forwarded
}

func (w *wire) ipv6Hosts(hosts ...*ipv6Host) {
	w.hear = func(frame []byte) {
		p, ok := parseIPv6(frame)
		if !ok {
			return
		}
		to := macAddr(frame)
		for _, h := range hosts {
			switch {
			case p.dst == allNodes && to == allNodesMAC && p.payload[0] == icmpv6EchoRequest:
				if h.deafEcho > 0 {
					h.deafEcho--
					continue
				}
				for _, a := range h.addrs {
					if a.IsLinkLocalUnicast() == p.src.IsLinkLocalUnicast() {
						reply := append([]byte{icmpv6EchoReply, 0, 0, 0}, p.payload[4:]...)
						w.deliver(h.delay, appendIPv6(nil, h.mac, p.from, a, p.src, unix.IPPROTO_ICMPV6, 64, reply, 2))
						break
					}
				}
			case to == h.mac && p.payload[0] == ndpNS && slices.Contains(h.addrs, p.dst):
				if h.deafNS > 0 {
					h.deafNS--
					continue
				}
				na := append([]byte{ndpNA, 0, 0, 0, 0x60, 0, 0, 0}, p.dst.AsSlice()...)
				if !h.omitsLLA {
					na = append(append(na, 2, 1), h.mac[:]...)
				}
				hops := uint8(255)
				if h.notOnLink {
					hops = 254
				}
				w.deliver(h.delay, appendIPv6(nil, h.mac, p.from, p.dst, p.src, unix.IPPROTO_ICMPV6, hops, na, 2))
			}
		}
	}
}

// solicited returns the addresses that got a neighbor solicitation, in order.
func (w *wire) solicited() []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []netip.Addr
	for _, s := range w.sent {
		if p, ok := parseIPv6(s.frame); ok && p.payload[0] == ndpNS {
			out = append(out, p.dst)
		}
	}
	return out
}

func ips(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, ip(s))
	}
	return out
}

var ipv6Job = Job{Method: envelopev1.Method_METHOD_IPV6_PROBE, Interface: testLink}

func ipv6Rows(s *envelopev1.SnapshotChunk) []string {
	var out []string
	for _, r := range s.GetIpv6Probe().GetRows() {
		a, _ := netip.AddrFromSlice(r.Ip)
		by := "echo"
		if r.Probe == envelopev1.Ipv6Probe_IPV6_PROBE_NEIGHBOR_SOLICITATION {
			by = "solicitation"
		}
		out = append(out, fmt.Sprintf("%v %v %s", a, macAddr(r.Mac), by))
	}
	return out
}

func row6(a string, m macAddr, by string) string { return fmt.Sprintf("%s %v %s", a, m, by) }

func ipv6Engine(t testing.TB, w *wire, exclude ...string) *Engine {
	t.Helper()
	cfg := attachedConfig("192.0.2.0/28")
	cfg.Exclude = cidrs(exclude...)
	e := newTestEngine(t, w, cfg)
	e.host = func() (hostState, error) {
		h := testHost()
		h.links[1].addrs = cidrs("2001:db8::2/64", "192.0.2.2/24", "fe80::ee/64", "2001:db8::3/64")
		return h, nil
	}
	return e
}

func TestIPv6Frames(t *testing.T) {
	msg := []byte{icmpv6EchoRequest, 0, 0, 0, 0x12, 0x34, 0, 1}
	frame := appendIPv6(nil, eyeMAC, allNodesMAC, ip("fe80::ee"), allNodes, unix.IPPROTO_ICMPV6, 1, msg, 2)
	p, ok := parseIPv6(append(slices.Clone(frame), 0, 0, 0)) // padding
	if !ok || p.from != eyeMAC || p.src != ip("fe80::ee") || p.dst != allNodes || p.hopLimit != 1 || p.next != 58 || len(p.payload) != 8 {
		t.Fatalf("read back as %+v, %v", p, ok)
	}
	// 0xfe80 + 0xee + 0xff02 + 1 + 8 + 58 + 0x8000 + 0x1234 + 1, as RFC 1071 adds.
	if got := binary.BigEndian.Uint16(p.payload[2:]); got != 0x6f15 {
		t.Errorf("checksum %#04x", got)
	}
	for i := range len(frame) {
		if _, ok := parseIPv6(frame[:i]); ok {
			t.Errorf("a frame that's cut off after %d bytes was read", i)
		}
	}
}

func TestIPv6ProbeFindsHostsByEcho(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.ipv6Hosts(
			&ipv6Host{mac: mac(1), addrs: ips("fe80::1", "2001:db8::1"), delay: 5 * time.Millisecond},
			&ipv6Host{mac: mac(2), addrs: ips("fe80::7"), deafEcho: 2}, // only hears the second round
		)
		e := ipv6Engine(t, w)
		start := time.Now()
		s := mustRun(t, e, ipv6Job)
		mustComplete(t, s)
		want := []string{row6("2001:db8::1", mac(1), "echo"), row6("fe80::1", mac(1), "echo"), row6("fe80::7", mac(2), "echo")}
		if got := ipv6Rows(s); !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
		if got := s.GetIpv6Probe().Rows[1].RepliedAt.AsTime(); !got.Equal(start.Add(5 * time.Millisecond)) {
			t.Errorf("replied after %v", got.Sub(start))
		}
		if i := s.Header.Target.GetInterface(); i.GetName() != testLink || i.GetAddressSpaceId() != testSpace {
			t.Errorf("target %v", s.Header.Target)
		}
		// Two rounds, from the link-local address and one address of the other prefix.
		var from []netip.Addr
		for _, f := range w.sent {
			p, _ := parseIPv6(f.frame)
			from = append(from, p.src)
		}
		if want := ips("fe80::ee", "2001:db8::2", "fe80::ee", "2001:db8::2"); !slices.Equal(from, want) {
			t.Errorf("sent from %v, want %v", from, want)
		}
	})
}

func TestIPv6ProbeSolicitsKnownHosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		quiet := &ipv6Host{mac: mac(1), addrs: ips("fe80::1", "2001:db8::1", "2001:db8::1:1"), deafEcho: 1 << 30, omitsLLA: true}
		w.ipv6Hosts(quiet)
		e := ipv6Engine(t, w, "2001:db8::1:0/112")
		e.known.heard(testLink, arpPair{ip("2001:db8::1"), mac(1)})
		e.known.heard(testLink, arpPair{ip("2001:db8::1:1"), mac(1)}) // excluded
		e.known.heard(testLink, arpPair{ip("2001:db8::9"), mac(9)})   // gone
		e.known.answered(testLink, arpPair{ip("192.0.2.9"), mac(9)}, time.Now())
		quiet.deafNS = 1
		for i := range forgetAfter {
			w.sent = nil
			s := mustRun(t, e, ipv6Job)
			mustComplete(t, s)
			if got, want := ipv6Rows(s), []string{row6("2001:db8::1", mac(1), "solicitation")}; !slices.Equal(got, want) {
				t.Errorf("run %d: rows %q, want %q", i, got, want)
			}
			want := ips("2001:db8::1", "2001:db8::9", "2001:db8::9")
			if i == 0 {
				want = ips("2001:db8::1", "2001:db8::9", "2001:db8::1", "2001:db8::9")
			}
			if got := w.solicited(); !slices.Equal(got, want) {
				t.Errorf("run %d: solicited %v, want %v", i, got, want)
			}
		}
		w.sent = nil
		mustRun(t, e, ipv6Job)
		if got := w.solicited(); !slices.Equal(got, ips("2001:db8::1")) {
			t.Errorf("solicited %v: a host that never answers isn't forgotten", got)
		}
	})
}

func TestIPv6ProbeIgnoresWhatDoesNotAnswerIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := ipv6Engine(t, w, "2001:db8::5/128")
		e.known.heard(testLink, arpPair{ip("2001:db8::7"), mac(7)})
		icmp := func(m macAddr, src, dst string, hops uint8, msg []byte) []byte {
			return appendIPv6(nil, m, eyeMAC, ip(src), ip(dst), unix.IPPROTO_ICMPV6, hops, msg, 2)
		}
		advert := func(target string, m macAddr) []byte {
			na := append([]byte{ndpNA, 0, 0, 0, 0x60, 0, 0, 0}, ip(target).AsSlice()...)
			return append(append(na, 2, 1), m[:]...)
		}
		w.hear = func(frame []byte) {
			p, _ := parseIPv6(frame)
			if p.payload[0] == ndpNS {
				w.deliver(0, icmp(mac(7), "2001:db8::7", "fe80::ee", 254, advert("2001:db8::7", mac(7)))) // from off the link
				w.deliver(0, icmp(mac(7), "2001:db8::7", "fe80::ee", 255, advert("2001:db8::7", macAddr{})))
				w.deliver(0, icmp(mac(8), "2001:db8::8", "fe80::ee", 255, advert("2001:db8::8", mac(8)))) // nobody asked
				w.deliver(0, icmp(mac(8), "2001:db8::8", "fe80::ee", 255, advert("2001:db8::8", mac(8))[:20]))
				return
			}
			reply := append([]byte{icmpv6EchoReply, 0, 0, 0}, p.payload[4:]...)
			w.deliver(0, icmp(mac(5), "2001:db8::5", "fe80::ee", 64, reply))   // excluded
			w.deliver(0, icmp(mac(6), "2001:db8::6", "fe80::99", 64, reply))   // to someone else
			w.deliver(0, icmp(mac(6), "ff02::6", "fe80::ee", 64, reply))       // from a group
			w.deliver(0, icmp(mac(6), "::", "fe80::ee", 64, reply))            // from nobody
			w.deliver(0, icmp(mac(6), "2001:db8::2", "fe80::ee", 64, reply))   // from the eye's own address
			w.deliver(0, icmp(broadcastMAC, "fe80::6", "fe80::ee", 64, reply)) // from a group's MAC
			w.deliver(0, icmp(mac(6), "fe80::6", "fe80::ee", 64, reply[:12]))  // cut short
			w.deliver(0, icmp(mac(4), "fe80::4", "fe80::ee", 64, reply))       // the only answer
			other := slices.Clone(reply)
			other[len(other)-1]++
			w.deliver(0, icmp(mac(6), "fe80::6", "fe80::ee", 64, other)) // to another request
		}
		s := mustRun(t, e, ipv6Job)
		mustComplete(t, s)
		if got, want := ipv6Rows(s), []string{row6("fe80::4", mac(4), "echo")}; !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
	})
}

func TestIPv6ProbeLimitsItsRows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := ipv6Engine(t, w)
		once := false
		w.hear = func(frame []byte) {
			p, _ := parseIPv6(frame)
			if once || p.payload[0] != icmpv6EchoRequest {
				return
			}
			once = true
			reply := append([]byte{icmpv6EchoReply, 0, 0, 0}, p.payload[4:]...)
			for i := range maxIPv6Rows + 10 {
				src := netip.AddrFrom16([16]byte{0xfe, 0x80, 14: byte(i >> 8), 15: byte(i + 1)})
				if i&0xff == 0xff {
					src = netip.AddrFrom16([16]byte{0xfe, 0x80, 13: 1, 14: byte(i >> 8), 15: 1})
				}
				w.deliver(0, appendIPv6(nil, madeUpMAC(i), eyeMAC, src, p.src, unix.IPPROTO_ICMPV6, 64, reply, 2))
			}
		}
		s := mustRun(t, e, ipv6Job)
		if n := len(s.GetIpv6Probe().Rows); n != maxIPv6Rows || !s.Header.Complete || len(s.Header.Errors) != 1 {
			t.Errorf("%d rows, complete %v, errors %v", n, s.Header.Complete, s.Header.Errors)
		}
	})
}

func TestIPv6ProbeNeedsAnAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := ipv6Engine(t, w)
		e.host = func() (hostState, error) {
			h := testHost()
			h.links[1].addrs = cidrs("192.0.2.2/24")
			return h, nil
		}
		wantIncomplete(t, mustRun(t, e, ipv6Job), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE)
		if len(w.sent) > 0 {
			t.Errorf("%d frames were sent", len(w.sent))
		}
	})
}

// Whoever is there, whatever is excluded and whenever it stops: excluded addresses are never
// solicited or reported, the rate holds, and a complete run finds everyone who answers.
func TestPropertyIPv6Probe(t *testing.T) {
	for seed := range seeds(t, 300) {
		rnd := randomFor(seed)
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			address := func() netip.Addr {
				a := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(16 + rnd.IntN(200))}
				if rnd.IntN(2) == 0 {
					a = [16]byte{0xfe, 0x80, 15: byte(16 + rnd.IntN(200))}
				}
				return netip.AddrFrom16(a)
			}
			var exclude []string
			for range rnd.IntN(4) {
				exclude = append(exclude, netip.PrefixFrom(address(), 122+rnd.IntN(7)).Masked().String())
			}
			excluded := func(a netip.Addr) bool {
				return slices.ContainsFunc(exclude, func(p string) bool { return cidr(p).Contains(a) })
			}
			e := ipv6Engine(t, w, exclude...)
			rate := 1 + rnd.IntN(300)
			cfg := *e.now.cfg
			cfg.Interfaces = []Interface{{Name: testLink, AddressSpaceID: testSpace, Rate: rate}}
			if err := e.Apply(cfg); err != nil {
				t.Fatal(err)
			}
			var there []*ipv6Host
			want := map[string]bool{}
			for i := range rnd.IntN(40) {
				h := &ipv6Host{
					mac: mac(byte(i + 1)), addrs: []netip.Addr{address()}, delay: time.Duration(rnd.IntN(999)) * time.Millisecond,
					deafEcho: rnd.IntN(6), deafNS: rnd.IntN(3), omitsLLA: rnd.IntN(2) == 0,
				}
				there = append(there, h)
				known := rnd.IntN(2) == 0
				if known {
					e.known.heard(testLink, arpPair{h.addrs[0], h.mac})
				}
				// Each round has a request from both of the eye's addresses, and it takes one
				// that suits the host. Hosts count both.
				var hears bool
				for n := h.deafEcho; n < 4; n++ {
					hears = hears || n%2 == 0 == h.addrs[0].IsLinkLocalUnicast()
				}
				if a := h.addrs[0]; !excluded(a) && (hears || known && h.deafNS < 2) {
					want[fmt.Sprintf("%v %v", a, h.mac)] = true
				}
			}
			w.ipv6Hosts(there...)
			stopped := rnd.IntN(3) == 0
			if stopped {
				time.AfterFunc(time.Duration(rnd.IntN(4000))*time.Millisecond, func() {
					at := time.Now()
					e.Stop()
					if took := time.Since(at); took > 0 {
						t.Errorf("seed %d: stopping took %v", seed, took)
					}
				})
			}
			synctest.Wait()
			res, err := e.Run(t.Context(), ipv6Job)
			for _, a := range w.solicited() {
				if excluded(a) {
					t.Errorf("seed %d: solicited %v, which is excluded", seed, a)
				}
			}
			if err := checkRate(w.sentAt(), rate, limiterBurst(rate), 0); err != nil {
				t.Errorf("seed %d: a rate of %d: %v", seed, rate, err)
			}
			if err != nil || !res.Snapshot.Header.Complete {
				if !stopped {
					t.Errorf("seed %d: %v, %v", seed, err, res)
				}
				return
			}
			got := map[string]bool{}
			for _, r := range ipv6Rows(res.Snapshot) {
				got[r[:strings.LastIndexByte(r, ' ')]] = true
			}
			for r := range want {
				if !got[r] {
					t.Errorf("seed %d: %s is missing", seed, r)
				}
				delete(got, r)
			}
			if len(got) > 0 {
				t.Errorf("seed %d: these shouldn't be there: %v", seed, got)
			}
		})
		if t.Failed() {
			return
		}
	}
}

// Anyone on the link can send these, so reading them must never panic.
func FuzzReceive(f *testing.F) {
	id := echoID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	own := ip("fe80::ee")
	echo := append(append([]byte{icmpv6EchoReply, 0, 0, 0}, id[:2]...), append([]byte{0, 1}, id[2:]...)...)
	na := append([]byte{ndpNA, 0, 0, 0, 0x60, 0, 0, 0}, ip("fe80::1").AsSlice()...)
	na = append(append(na, 2, 1), eyeMAC[:]...)
	f.Add(appendIPv6(nil, mac(1), eyeMAC, ip("fe80::1"), own, unix.IPPROTO_ICMPV6, 64, echo, 2))
	f.Add(appendIPv6(nil, mac(1), eyeMAC, ip("fe80::1"), own, unix.IPPROTO_ICMPV6, 255, na, 2))
	f.Add(appendARP(nil, mac(1), eyeMAC, arpPacket{op: arpReply, senderMAC: mac(1), senderIP: ip("192.0.2.1"), targetMAC: eyeMAC, targetIP: ip("192.0.2.2")}))
	f.Add([]byte{3, 3, 0, 0, 0, 0, 0, 0, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 2, 198, 18, 0, 1, 0x80, 0, 0, 22})
	f.Fuzz(func(t *testing.T, b []byte) {
		at := time.Unix(1, 0)
		v6 := &ipv6Answers{
			id: id, own: map[netip.Addr]bool{own: true},
			asked: map[netip.Addr]bool{ip("fe80::1"): true}, at: map[ipv6Reply]time.Time{}, perMAC: map[macAddr]int{}, voucher: newKnownHosts().voucher(testLink),
		}
		v6.receive(b, at)
		for r := range v6.at {
			if !r.mac.host() || !r.ip.Is6() {
				t.Errorf("a reply from %v at %v", r.ip, r.mac)
			}
		}
		v4 := newARPAnswers(ip("192.0.2.2"))
		v4.asked[ip("192.0.2.1")] = true
		v4.receive(b, at)
		p := &hostProber{waiting: map[netip.Addr]chan echoReply{}, refused: map[flow]chan netip.Addr{}}
		p.receive(ip("192.0.2.1"), b, at)
	})
}
