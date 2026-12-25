package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// madeUp returns an address that nobody has, a different one for each number.
func madeUp(n int) netip.Addr {
	a := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0xff}
	binary.BigEndian.PutUint64(a[8:], uint64(n)) //nolint:gosec // not negative
	return netip.AddrFrom16(a)
}

// madeUpMAC is the same for MACs.
func madeUpMAC(n int) macAddr {
	m := macAddr{0x06}
	binary.BigEndian.PutUint32(m[2:], uint32(n)) //nolint:gosec // it fits
	return m
}

// One device can answer the eye's probes from as many IPv6 addresses as it likes, and be faster than
// everybody else. The others are found all the same, run after run, and the eye doesn't remember
// ever more.
func TestOneDeviceDoesNotHideTheOthersIPv6(t *testing.T) {
	for name, tt := range map[string]struct {
		mac func(n int) macAddr // that it answers with
		new bool                // whether hosts are found that come after it
	}{
		"with one MAC":    {func(int) macAddr { return mac(0xbd) }, true},
		"with many of it": {madeUpMAC, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &wire{}
				talks := &ipv6Host{mac: mac(1), addrs: ips("fe80::1"), delay: 5 * time.Millisecond}
				// Like Windows, it doesn't answer a request to everyone.
				quiet := &ipv6Host{mac: mac(2), addrs: ips("fe80::2"), delay: 5 * time.Millisecond, deafEcho: 1 << 30}
				late := &ipv6Host{mac: mac(3), addrs: ips("fe80::3"), delay: 5 * time.Millisecond, deafEcho: 1 << 30}
				w.ipv6Hosts(talks, quiet, late)
				honest := w.hear
				e := ipv6Engine(t, w)
				e.known.heard(testLink, arpPair{ip("fe80::2"), mac(2)})
				mustComplete(t, mustRun(t, e, ipv6Job))

				n := 0
				w.hear = func(frame []byte) {
					if p, ok := parseIPv6(frame); ok && p.payload[0] == icmpv6EchoRequest {
						reply := append([]byte{icmpv6EchoReply, 0, 0, 0}, p.payload[4:]...)
						for range maxIPv6Rows + 100 {
							n++
							w.deliver(0, appendIPv6(nil, tt.mac(n), eyeMAC, madeUp(n), p.src, unix.IPPROTO_ICMPV6, 64, reply, 2))
						}
					}
					honest(frame)
				}
				late.deafEcho = 0
				for run := range 6 {
					s := mustRun(t, e, ipv6Job)
					if !s.Header.Complete || len(s.Header.Errors) == 0 {
						t.Errorf("run %d: complete is %v, with %v", run, s.Header.Complete, s.Header.Errors)
					}
					rows := ipv6Rows(s)
					want := []string{row6("fe80::1", mac(1), "echo"), row6("fe80::2", mac(2), "solicitation")}
					if tt.new {
						want = append(want, row6("fe80::3", mac(3), "echo"))
					}
					for _, r := range want {
						if !slices.Contains(rows, r) {
							t.Errorf("run %d: %s is missing from %d rows", run, r, len(rows))
						}
					}
					if len(rows) > maxIPv6Known+maxIPv6Rows {
						t.Errorf("run %d has %d rows", run, len(rows))
					}
				}
				if got := len(e.known.pairs(testLink, everyIPv6)); got > maxIPv6Known {
					t.Errorf("the eye remembers %d addresses", got)
				}
			})
		})
	}
}

// A gateway can answer for all the hosts behind it. Not all of them fit in its share, and the eye says
// so, and whose it is.
func TestAGatewayWithManyAddressesIsNamed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		gateway := &ipv6Host{mac: mac(0xa1), delay: time.Millisecond, deafEcho: 1 << 30}
		for n := range maxPerMAC + 50 {
			gateway.addrs = append(gateway.addrs, madeUp(n))
		}
		w.ipv6Hosts(gateway)
		e := ipv6Engine(t, w)
		names, _ := dnsEngine(t, attachedConfig("192.0.2.0/24"), func(dnsQuery) *dns.Msg { return ptr("a.example.") })
		few := func() {
			for _, a := range gateway.addrs[:maxPerMAC] {
				e.known.heard(testLink, arpPair{a, gateway.mac})
				names.names.found(testLink, a, gateway.mac, time.Now())
			}
		}
		lookups := Job{Method: dnsJob.Method, Interface: testLink}
		few()
		mustComplete(t, mustRun(t, e, ipv6Job)) // and it has nothing to say
		mustComplete(t, mustRun(t, names, lookups))
		for _, a := range gateway.addrs {
			e.known.heard(testLink, arpPair{a, gateway.mac})
			names.names.found(testLink, a, gateway.mac, time.Now())
		}
		for what, s := range map[string]*envelopev1.SnapshotChunk{"probe": mustRun(t, e, ipv6Job), "lookups": mustRun(t, names, lookups)} {
			if errs := s.Header.Errors; !s.Header.Complete || len(errs) != 1 || !strings.Contains(errs[0].Message, gateway.mac.String()+" has more than 256 IPv6 addresses") {
				t.Errorf("the %s say %v", what, errs)
			}
		}
		if s := mustRun(t, e, ipv6Job); len(s.GetIpv6Probe().Rows) != maxPerMAC || len(s.Header.Errors) != 0 {
			t.Errorf("once it's over: %d rows, %v", len(s.GetIpv6Probe().Rows), s.Header.Errors)
		}
	})
}

// What's only been heard doesn't take the place of what has answered.
func TestMadeUpAddressesDoNotTakeAllTheRoom(t *testing.T) {
	k := newKnownHosts()
	at := time.Unix(1, 0)
	k.answered(testLink, arpPair{ip("fe80::1"), mac(1)}, at)
	for n := range 2 * maxIPv6Known {
		k.heard(testLink, arpPair{madeUp(n), madeUpMAC(n)})
	}
	k.answered(testLink, arpPair{ip("fe80::2"), mac(2)}, at.Add(time.Second))
	for n := range 2 * maxPerMAC {
		k.answered(testLink, arpPair{madeUp(-n - 1), mac(0xbd)}, at.Add(2*time.Second))
	}
	if got := len(k.pairs(testLink, everyIPv6)); got != maxIPv6Known {
		t.Errorf("%d addresses, want %d", got, maxIPv6Known)
	}
	first := k.foremost(testLink, everyIPv6, 2+maxPerMAC)
	for _, p := range []arpPair{{ip("fe80::1"), mac(1)}, {ip("fe80::2"), mac(2)}} {
		if !k.has(testLink, p) || !slices.Contains(first, p) {
			t.Errorf("%v isn't among the first to be asked", p)
		}
	}
	for _, p := range first[:len(first):len(first)] {
		if !k.has(testLink, p) {
			t.Errorf("%v is, and has never answered", p)
			break
		}
	}
	// IPv4 has its own limits, by address.
	for n := range 100 {
		k.answered(testLink, arpPair{ip("192.0.2.1"), madeUpMAC(n)}, at)
	}
	if got := len(k.pairs(testLink, everyIPv4)); got != maxMACsPerIP {
		t.Errorf("%d MACs have the same IPv4 address, want %d", got, maxMACsPerIP)
	}
	// Once they've gone, there's room again.
	for _, p := range k.pairs(testLink, everyIPv4) {
		for range forgetAfter {
			k.missed(testLink, p)
		}
	}
	k.answered(testLink, arpPair{ip("192.0.2.1"), mac(1)}, at)
	if !k.has(testLink, arpPair{ip("192.0.2.1"), mac(1)}) {
		t.Error("the places of those who have gone aren't free")
	}
}

// A device answers for another one's address with one MAC after the other, and is faster. A host that
// the eye knows is still found, and one that answers for a whole range can't make the snapshot or
// the eye's memory grow without end.
func TestOneDeviceDoesNotHideAnothersMAC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(1), ip: ip("192.0.2.17"), delay: 5 * time.Millisecond})
		honest := w.hear
		e := newTestEngine(t, w, attachedConfig("192.0.2.16/28"))
		mustComplete(t, mustRun(t, e, sweepJob))
		n := 0
		w.hear = func(frame []byte) {
			if p, ok := parseARP(frame); ok && p.op == arpRequest && macAddr(frame) == broadcastMAC {
				for range 3 * maxMACsPerIP {
					n++
					w.deliver(0, appendARP(nil, madeUpMAC(n), eyeMAC, arpPacket{
						op: arpReply, senderMAC: madeUpMAC(n), senderIP: p.targetIP, targetMAC: eyeMAC, targetIP: p.senderIP,
					}))
				}
			}
			honest(frame)
		}
		for run := range 5 {
			s := mustRun(t, e, sweepJob)
			if rows := sweepRows(s); !slices.Contains(rows, row("192.0.2.17", mac(1))) || len(rows) > 14*(maxMACsPerIP+1) {
				t.Errorf("run %d: the host isn't in the rows, or there are too many: %d", run, len(rows))
			}
		}
		if got := len(e.known.pairs(testLink, everyIPv4)); got > 14*maxMACsPerIP {
			t.Errorf("the eye remembers %d pairs", got)
		}
	})
}

// The MAC in an answer isn't always the sender's. A device answers for free addresses in the name of
// another one. That one counts with its own address, and with no other, and the eye says who did it.
func TestAnswersInTheNameOfAnotherDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		victim := &arpHost{mac: mac(1), ip: ip("192.0.2.17"), delay: 5 * time.Millisecond}
		w.arpHosts(victim)
		honest := w.hear
		e := newTestEngine(t, w, attachedConfig("192.0.2.16/28"))
		liar := func(frame []byte) {
			if p, ok := parseARP(frame); ok && p.op == arpRequest {
				w.deliver(0, appendARP(nil, mac(0xbd), eyeMAC, arpPacket{
					op: arpReply, senderMAC: victim.mac, senderIP: p.targetIP, targetMAC: eyeMAC, targetIP: p.senderIP,
				}))
			}
		}
		w.hear = func(frame []byte) { liar(frame); honest(frame) }
		for run := range 2 {
			s := mustRun(t, e, sweepJob)
			if rows := sweepRows(s); !slices.Equal(rows, []string{row("192.0.2.17", victim.mac)}) {
				t.Errorf("sweep %d: rows %q", run, rows)
			}
			if errs := s.Header.Errors; !s.Header.Complete || len(errs) != 1 || !strings.Contains(errs[0].Message, mac(0xbd).String()) {
				t.Errorf("sweep %d: %v", run, errs)
			}
		}
		// The device has left, and somebody says that it's still there.
		w.hear = liar
		s := mustRun(t, e, refreshJob)
		if rows := s.GetArpRefresh().Rows; len(rows) != 1 || rows[0].RepliedAt != nil {
			t.Errorf("a refresh found %v", rows)
		}
		// An access point that answers for a client that nobody has ever heard itself is all there is.
		e = newTestEngine(t, w, attachedConfig("192.0.2.16/28"))
		w.hear = func(frame []byte) {
			if p, ok := parseARP(frame); ok && p.targetIP == victim.ip {
				liar(frame)
			}
		}
		for range 2 {
			s := mustRun(t, e, sweepJob)
			mustComplete(t, s)
			if rows := sweepRows(s); !slices.Equal(rows, []string{row("192.0.2.17", victim.mac)}) {
				t.Errorf("through an access point: rows %q", rows)
			}
		}
	})
}

// Or it makes up a device for each free address, all of them in its own frames.
func TestNobodyAnswersForManyOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(1), ip: ip("192.0.2.17"), delay: 5 * time.Millisecond})
		honest := w.hear
		n := 0
		w.hear = func(frame []byte) {
			if p, ok := parseARP(frame); ok && p.op == arpRequest && p.targetIP != ip("192.0.2.17") {
				n++
				w.deliver(0, appendARP(nil, mac(0xbd), eyeMAC, arpPacket{
					op: arpReply, senderMAC: madeUpMAC(n), senderIP: p.targetIP, targetMAC: eyeMAC, targetIP: p.senderIP,
				}))
			}
			honest(frame)
		}
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/26"))
		s := mustRun(t, e, sweepJob)
		if rows := sweepRows(s); !slices.Equal(rows, []string{row("192.0.2.17", mac(1))}) {
			t.Errorf("rows %q", rows)
		}
		if errs := s.Header.Errors; !s.Header.Complete || len(errs) != 1 || !strings.Contains(errs[0].Message, mac(0xbd).String()) {
			t.Errorf("errors %v", errs)
		}
	})
}

// The same over IPv6, where an answer to a neighbor solicitation has a MAC in it.
func TestIPv6AnswersInTheNameOfAnotherDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		victim := &ipv6Host{mac: mac(1), addrs: ips("fe80::1"), delay: 5 * time.Millisecond}
		w.ipv6Hosts(victim)
		honest := w.hear
		w.hear = func(frame []byte) {
			if p, ok := parseIPv6(frame); ok && p.payload[0] == ndpNS {
				na := append([]byte{ndpNA, 0, 0, 0, 0x60, 0, 0, 0}, p.dst.AsSlice()...)
				na = append(append(na, 2, 1), victim.mac[:]...)
				w.deliver(0, appendIPv6(nil, mac(0xbd), eyeMAC, p.dst, p.src, unix.IPPROTO_ICMPV6, 255, na, 2))
			}
			honest(frame)
		}
		e := ipv6Engine(t, w)
		e.known.heard(testLink, arpPair{ip("fe80::9"), mac(0xbd)})
		s := mustRun(t, e, ipv6Job)
		if rows := ipv6Rows(s); !slices.Equal(rows, []string{row6("fe80::1", victim.mac, "echo")}) || len(s.Header.Errors) != 1 {
			t.Errorf("rows %q, errors %v", rows, s.Header.Errors)
		}
	})
}

// In a large range, that would make a snapshot that takes hundreds of megabytes.
func TestSweepLimitsTheMACsOfAllAddresses(t *testing.T) {
	own := ip("10.0.0.2")
	a := newARPAnswers(own)
	at := time.Unix(1, 0)
	n := 0
	for target := range hosts(cidr("10.0.0.0/16")) {
		a.ask(target)
		for range maxMACsPerIP {
			n++
			a.receive(appendARP(nil, madeUpMAC(n), eyeMAC, arpPacket{
				op: arpReply, senderMAC: madeUpMAC(n), senderIP: target, targetMAC: eyeMAC, targetIP: own,
			}), at)
		}
	}
	const each = 1<<16 - 2
	if got := len(a.at); got != each+maxExtraMACs || a.dropped != n-got {
		t.Errorf("%d replies counted and %d left out, want %d", got, a.dropped, each+maxExtraMACs)
	}
	if a.silent(ip("10.0.255.254")) {
		t.Error("an address that has answered counts as silent")
	}
}

// Somebody makes up addresses in a zone whose own server never says anything. That's not the fault of
// the server that the eye asks, so the names of the others are still looked up, and the eye soon
// stops asking about those addresses all the time.
func TestASilentZoneDoesNotStopTheOthersNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		silent := 0
		job := Job{Method: dnsJob.Method, Interface: testLink}
		e, _ := dnsEngine(t, attachedConfig("192.0.2.0/24"), func(q dnsQuery) *dns.Msg {
			switch {
			case strings.HasSuffix(q.name, ".f.f.8.b.d.0.1.0.0.2.ip6.arpa."): // what's made up
				silent++
				return nil
			case q.name == aliveName:
				return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}
			}
			return ptr("a.example.")
		})
		for n := range maxPerMAC {
			e.names.found(testLink, madeUp(n), mac(0xbd), time.Now())
		}
		time.Sleep(time.Second)
		e.names.found(testLink, ip("2001:db8::1"), mac(1), time.Now())
		s := mustRun(t, e, job)
		mustComplete(t, s)
		if want := dnsRow("2001:db8::1", hasNames, "a.example."); !slices.Contains(dnsRows(s), want) {
			t.Errorf("%s is missing from %d rows", want, len(dnsRows(s)))
		}
		silent = 0
		for range 24 * 12 {
			time.Sleep(5 * time.Minute)
			for n := range maxPerMAC {
				e.names.found(testLink, madeUp(n), mac(0xbd), time.Now())
			}
			mustRun(t, e, job)
		}
		if each := silent / maxPerMAC / queryRounds; each > 12 {
			t.Errorf("it asked %d times a day about each address that there's no answer for", each)
		}
	})
}

// Whoever has a zone of their own can give each address thousands of long names. One run only takes
// so many, and the next one goes on.
func TestLongNamesDoNotFillTheMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var names []string
		for n := range maxNames {
			names = append(names, strings.Repeat(strings.Repeat("a", 61)+".", 3)+fmt.Sprintf("%d.example.", n))
		}
		e, _ := dnsEngine(t, attachedConfig("192.0.2.0/24"), func(dnsQuery) *dns.Msg { return ptr(names...) })
		job := Job{Method: dnsJob.Method, Interface: testLink}
		const devices = 20
		for n := range devices * maxPerMAC {
			e.names.found(testLink, madeUp(n), madeUpMAC(n/maxPerMAC), time.Now())
		}
		seen := map[string]bool{}
		for run := 0; ; run++ {
			res, err := e.Run(t.Context(), job)
			if err != nil {
				t.Fatal(err)
			}
			mustComplete(t, res.Snapshot)
			if size := proto.Size(res.Snapshot); size > 2*maxNameBytes {
				t.Fatalf("run %d has %d bytes", run, size)
			}
			for _, r := range res.Snapshot.GetReverseDns().Rows {
				seen[string(r.Ip)] = true
			}
			if !res.More {
				break
			}
		}
		if len(seen) != devices*maxPerMAC {
			t.Errorf("%d addresses were looked up, want %d", len(seen), devices*maxPerMAC)
		}
	})
}

// A frame that a parser can't cope with is lost, and nothing else.
func TestAParserThatPanicsOnlyLosesItsFrame(t *testing.T) {
	bad := parser{parse: func(p *captured) (*envelopev1.PassiveEvent, []string, error) {
		_ = p.frame[len(p.frame)]
		return &envelopev1.PassiveEvent{}, nil, nil
	}}
	if event, malformed, err := bad.read(&captured{frame: []byte{1}}); event != nil || malformed != nil || err == nil || errors.Is(err, errNotReported) {
		t.Errorf("%v, %v, %v", event, malformed, err)
	}
}

// longQuery is an mDNS packet that a frame can carry, and that's a hundred times as large once its
// names are written out.
func longQuery(n int) []byte {
	b := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	for i := range 4 {
		size := 61
		if i == 3 {
			size = 59
		}
		b = append(b, byte(size))
		b = append(b, bytes.Repeat([]byte{0x01}, size)...) // each byte takes four characters
	}
	binary.BigEndian.PutUint32(b[13:], uint32(n)) //nolint:gosec // it fits
	b = append(b, 0, 0, 12, 0, 1)
	questions := 1
	for ; len(b) < 1400; questions++ {
		b = append(b, 0xc0, 12, 0, 12, 0, 1)
	}
	binary.BigEndian.PutUint16(b[4:], uint16(questions)) //nolint:gosec // a few hundred
	return b
}

// Names in a packet can point to others, so a small one can become a large event. One device could
// fill the outbox with them within minutes, and what the eye has found itself would be dropped.
func TestSmallPacketsDoNotMakeLargeEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onARP, onMDNS)
		defer e.Stop()
		const seconds = 60
		sent := 0
		for i := range 100 * seconds {
			frame := udpFrame(mac(66), "192.0.2.66:5353", "224.0.0.251:5353", longQuery(i))
			sent += len(frame)
			w.deliver(time.Duration(i)*10*time.Millisecond, frame)
		}
		for i := range seconds {
			w.deliver(time.Duration(i)*time.Second+time.Millisecond, news(mac(1), i))
		}
		time.Sleep((seconds + 1) * time.Second)
		synctest.Wait()
		size, others := 0, 0
		for _, ev := range w.taken() {
			size += proto.Size(ev.Event)
			if ev.Event.GetArp() != nil {
				others++
			}
		}
		if most := (macBurst + macEvents*seconds) * eventSize; size > most {
			t.Errorf("%d bytes made %d bytes of events, and %d are right", sent, size, most)
		}
		if others != seconds {
			t.Errorf("%d of the other device's %d events", others, seconds)
		}
	})
}

// Even with names so long that hardly any fit into a packet, and records that run out all the time, whoever
// announces them doesn't decide how much the eye sends. It's a tenth of what the interface gets.
func TestNobodyElseDecidesHowMuchTheEyeAsks(t *testing.T) {
	for _, rate := range []int{0, 20} { // the usual, and a gentle one
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			cfg := listenConfig(onMDNS)
			cfg.Interfaces[0].Rate = rate
			e := newTestEngine(t, w, cfg)
			defer e.Stop()
			synctest.Wait()
			long := strings.Repeat("x", 60)
			for i := range 3000 {
				host := fmt.Sprintf("h%d.%s.%s.%s.local.", i, long, long, long)
				w.deliver(time.Duration(i)*10*time.Millisecond, udpFrame(mac(66), "192.0.2.66:5353", "224.0.0.251:5353",
					mdnsPacket(true, fmt.Sprintf("s%d._x._tcp.local. 5 SRV 0 0 80 %s", i, host), host+" 5 A 192.0.2.66")))
			}
			time.Sleep(40 * time.Second)
			synctest.Wait()
			most := max(cfg.Interfaces[0].rate()/10, 1)
			if err := checkRate(w.sentAt(), most, 1, 0); err != nil {
				t.Errorf("with %d a second for the interface: %v", cfg.Interfaces[0].rate(), err)
			}
			if n := len(w.sentAt()); n < 10*most {
				t.Errorf("it only sent %d packets, so this shows nothing", n)
			}
		})
	}
}

// A device announces thousands of services that only last for a second. The eye doesn't spend its
// time on asking for them, and still notices when somebody else's is gone.
func TestOneDeviceDoesNotKeepTheEyeAsking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onMDNS)
		defer e.Stop()
		const seconds = 300
		for s := range seconds {
			for i := range 20 {
				var records []string
				for j := range 50 {
					records = append(records, fmt.Sprintf("_x._tcp.local. 1 PTR s%d._x._tcp.local.", (s%5)*1000+i*50+j))
				}
				w.deliver(time.Duration(s)*time.Second+time.Duration(i)*50*time.Millisecond,
					udpFrame(mac(66), "192.0.2.66:5353", "224.0.0.251:5353", mdnsPacket(true, records...)))
			}
		}
		// Each with a type of its own, so that each takes a question.
		for i := range 5000 {
			w.deliver(time.Duration(i)*50*time.Millisecond, udpFrame(mac(66), "192.0.2.66:5353", "224.0.0.251:5353",
				mdnsPacket(true, fmt.Sprintf("_x%d._tcp.local. 1 PTR s._x%d._tcp.local.", i, i), fmt.Sprintf(allTypes+" 4500 PTR _x%d._tcp.local.", i))))
		}
		printer := udpFrame(mac(1), "192.0.2.1:5353", "224.0.0.251:5353", mdnsPacket(true, ippService, allTypes+" 4500 PTR _ipp._tcp.local."))
		w.deliver(150*time.Second, printer) // it leaves without a word
		time.Sleep(seconds * time.Second)
		synctest.Wait()
		// While questions wait for their turn, more come up, and share a packet with them.
		if n := len(w.sentAt()); n > 2*seconds {
			t.Errorf("the eye sent %d packets in %d seconds", n, seconds)
		}
		gone := false
		for _, ev := range w.taken() {
			gone = gone || ev.Event.GetMdns().GetUnanswered().GetName() == "_ipp._tcp.local."
		}
		if !gone {
			t.Error("nobody noticed that the printer has gone")
		}
		if types := e.services[testSpace+"/"+testLink].questions(); len(types) > maxTypesPerMAC+1 ||
			!slices.ContainsFunc(types, func(q *envelopev1.MdnsQuestion) bool { return q.Name == "_ipp._tcp.local." }) {
			t.Errorf("it asks for %d types of service, and the printer's has to be one", len(types))
		}
	})
}
