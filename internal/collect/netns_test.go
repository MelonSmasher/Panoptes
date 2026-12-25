//go:build netns

package collect

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"golang.org/x/net/bpf"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// These tests send real packets through a veth pair in a namespace of their own. The eye has
// one end, eye0. The test plays the network on the other, far0.

func sh(t testing.TB, line string) string {
	t.Helper()
	args := strings.Fields(line)
	out, err := exec.CommandContext(t.Context(), args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", line, err, out)
	}
	return string(out)
}

// farEnd is the network that the eye is attached to.
type farEnd struct {
	conn linkConn

	mu    sync.Mutex
	heard []sentFrame
	hear  func(frame []byte)
}

// layCable sets up both ends of a cable, and gives the eye its addresses.
func layCable(t testing.TB, addrs ...string) *farEnd {
	t.Helper()
	sh(t, "ip link set lo up")
	sh(t, "ip link add eye0 type veth peer name far0")
	sh(t, "ip link set far0 addrgenmode none")
	for _, a := range addrs {
		sh(t, "ip addr add "+a+" dev eye0")
	}
	sh(t, "ip link set eye0 up")
	sh(t, "ip link set far0 up")

	waitUntilReady(t, "eye0")
	conn, err := openPacket(waitUntilReady(t, "far0"), []bpf.Instruction{bpf.RetConstant{Val: maxFrame}})
	if err != nil {
		t.Fatal(err)
	}
	f := &farEnd{conn: conn}
	var reader sync.WaitGroup
	reader.Go(func() {
		buf := make([]byte, maxFrame)
		for {
			n, err := conn.Receive(buf)
			if err != nil {
				return
			}
			frame := slices.Clone(buf[:n])
			f.mu.Lock()
			f.heard = append(f.heard, sentFrame{frame, time.Now()})
			hear := f.hear
			f.mu.Unlock()
			if hear != nil {
				hear(frame)
			}
		}
	})
	t.Cleanup(func() {
		_ = conn.Close()
		reader.Wait()
	})
	return f
}

// waitUntilReady waits for an interface that was just switched on. The kernel takes a moment
// to notice that there's a carrier.
func waitUntilReady(t testing.TB, name string) hostLink {
	t.Helper()
	for range 500 {
		host, err := readHost()
		if err != nil {
			t.Fatal(err)
		}
		if l, ok := host.link(name); ok && l.ready {
			return l
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s didn't come up", name)
	return hostLink{}
}

func (f *farEnd) setHear(hear func([]byte)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hear, f.heard = hear, nil
}

// requests returns the ARP requests that arrived, with when they did.
func (f *farEnd) requests() (asked []netip.Addr, to []macAddr, at []time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.heard {
		if p, ok := parseARP(h.frame); ok && p.op == arpRequest {
			asked, to, at = append(asked, p.targetIP), append(to, macAddr(h.frame)), append(at, h.at)
		}
	}
	return asked, to, at
}

// answerARP makes hosts answer for their addresses. Each reply goes through wrap first, if
// there is one.
func (f *farEnd) answerARP(hosts map[string]macAddr, wrap func(ip string, reply []byte) []byte) {
	f.setHear(func(frame []byte) {
		p, ok := parseARP(frame)
		if !ok || p.op != arpRequest {
			return
		}
		m, ok := hosts[p.targetIP.String()]
		if to := macAddr(frame); !ok || to != broadcastMAC && to != m {
			return
		}
		reply := appendARP(nil, m, p.senderMAC, arpPacket{
			op: arpReply, senderMAC: m, senderIP: p.targetIP, targetMAC: p.senderMAC, targetIP: p.senderIP,
		})
		if wrap != nil {
			reply = wrap(p.targetIP.String(), reply)
		}
		_ = f.conn.Send(reply)
	})
}

func netnsEngine(t testing.TB, cfg Config) *Engine {
	t.Helper()
	return netnsListener(t, cfg, func(Event) {})
}

func netnsListener(t testing.TB, cfg Config, events func(Event)) *Engine {
	t.Helper()
	e, err := New(Options{Guard: func() error { return nil }, Events: events, AllowContainerInterfaces: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Stop)
	return e
}

func eye0Config(prefix string, exclude ...string) Config {
	cfg := attachedConfig(prefix, exclude...)
	cfg.Interfaces[0].Name, cfg.Ranges[0].Interface = "eye0", "eye0"
	return cfg
}

func TestNetnsARPSweepAndRefresh(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24")
	there := map[string]macAddr{"192.0.2.1": mac(1), "192.0.2.9": mac(9), "192.0.2.20": mac(20), "192.0.2.77": mac(77)}
	f.answerARP(there, nil)
	cfg := eye0Config("192.0.2.0/26", "192.0.2.16/29")
	cfg.Interfaces[0].Rate = 200
	e := netnsEngine(t, cfg)

	before := time.Now()
	s := mustRun(t, e, sweepJob)
	mustComplete(t, s)
	if got, want := sweepRows(s), []string{row("192.0.2.1", mac(1)), row("192.0.2.9", mac(9))}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
	for _, r := range s.GetArpSweep().Rows {
		if at := r.RepliedAt.AsTime(); at.Before(before) || at.After(time.Now()) {
			t.Errorf("a reply from %v", at)
		}
	}
	if got, want := skipped(s), cidrs("192.0.2.2/32", "192.0.2.16/29"); !slices.Equal(got, want) {
		t.Errorf("skipped %v, want %v", got, want)
	}
	asked, _, at := f.requests()
	var want []netip.Addr
	for a := range hosts(cidr("192.0.2.0/26")) {
		if a != ip("192.0.2.2") && !cidr("192.0.2.16/29").Contains(a) {
			want = append(want, a)
		}
	}
	if !slices.Equal(asked, want) {
		t.Errorf("on the wire: requests for %v, want %v", asked, want)
	}
	if err := checkRate(at, 200, limiterBurst(200), 50*time.Millisecond); err != nil {
		t.Error(err)
	}

	delete(there, "192.0.2.9")
	f.answerARP(there, nil)
	s = mustRun(t, e, refreshJob)
	mustComplete(t, s)
	if got, want := refreshRows(s), []string{row("192.0.2.1", mac(1)) + " true", row("192.0.2.9", mac(9)) + " false"}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
	if _, to, _ := f.requests(); !slices.Equal(to, []macAddr{mac(1), mac(9), mac(9)}) {
		t.Errorf("the refresh sent requests to %v", to)
	}
}

// On a port that carries VLANs too, the frames of a VLAN are another network's.
func TestNetnsOtherVLANsAreNotHeard(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24")
	tag := func(tci uint16, frame []byte) []byte {
		out := slices.Clone(frame[:12])
		out = binary.BigEndian.AppendUint16(out, 0x8100)
		out = binary.BigEndian.AppendUint16(out, tci)
		return append(out, frame[12:]...)
	}
	f.answerARP(map[string]macAddr{"192.0.2.1": mac(1), "192.0.2.3": mac(3), "192.0.2.4": mac(4), "192.0.2.5": mac(5)},
		func(ip string, reply []byte) []byte {
			switch ip {
			case "192.0.2.3":
				return tag(30, reply)
			case "192.0.2.4":
				return tag(5<<13, reply) // only a priority
			case "192.0.2.5":
				return tag(5<<13|30, reply)
			}
			return reply
		})
	s := mustRun(t, netnsEngine(t, eye0Config("192.0.2.0/29")), sweepJob)
	mustComplete(t, s)
	if got, want := sweepRows(s), []string{row("192.0.2.1", mac(1)), row("192.0.2.4", mac(4))}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
}

func TestNetnsStopReturnsWithinASecond(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24")
	cfg := eye0Config("192.0.2.0/24")
	cfg.Interfaces[0].Rate = 1 // so that it's always waiting for the rate
	for name, stop := range map[string]func(*Engine, context.CancelFunc){
		"Stop":   func(e *Engine, _ context.CancelFunc) { e.Stop() },
		"cancel": func(_ *Engine, cancel context.CancelFunc) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			e := netnsEngine(t, cfg)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var stopped time.Time
			time.AfterFunc(1200*time.Millisecond, func() {
				stopped = time.Now()
				stop(e, cancel)
			})
			res, err := e.Run(ctx, sweepJob)
			if err != nil {
				t.Fatal(err)
			}
			if took := time.Since(stopped); took > time.Second {
				t.Errorf("it took %v to stop", took)
			}
			wantIncomplete(t, res.Snapshot, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
			time.Sleep(50 * time.Millisecond) // for what's still on the wire
			asked, _, _ := f.requests()
			time.Sleep(1100 * time.Millisecond)
			if later, _, _ := f.requests(); len(later) != len(asked) {
				t.Errorf("%d more requests after it stopped", len(later)-len(asked))
			}
		})
	}
}

func TestNetnsLosingTheInterface(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24")
	f.answerARP(map[string]macAddr{"192.0.2.1": mac(1)}, nil)
	e := netnsEngine(t, eye0Config("192.0.2.0/24"))
	for _, c := range []struct{ name, during, after string }{
		{"the carrier comes and goes", "ip link set far0 down", "ip link set far0 up"},
		{"it goes down", "ip link set eye0 down", ""},
		{"it stays down", "", ""},
		{"it goes away", "ip link set eye0 up", "ip link del eye0"},
		{"it stays away", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var steps sync.WaitGroup
			defer steps.Wait() // the commands are killed when the test ends
			step := func(after time.Duration, line string) {
				if line != "" {
					steps.Go(func() {
						time.Sleep(after)
						sh(t, line)
					})
				}
			}
			if c.name == "it goes away" {
				sh(t, c.during)
				waitUntilReady(t, "eye0")
			} else {
				step(300*time.Millisecond, c.during)
			}
			step(600*time.Millisecond, c.after)
			wantIncomplete(t, mustRun(t, e, sweepJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE)
		})
	}
}

// The eye's container has no capability but NET_RAW.
func TestNetnsNeedsOnlyNetRaw(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	const second = "PANOPTES_ONLY_NET_RAW"
	if os.Getenv(second) == "" {
		f := layCable(t, "192.0.2.2/24")
		f.answerARP(map[string]macAddr{"192.0.2.1": mac(1)}, nil)
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "setpriv", "--securebits=+noroot", "--bounding-set=-all,+net_raw",
			"--inh-caps=-all,+net_raw", "--ambient-caps=-all,+net_raw", exe, "-test.run=^TestNetnsNeedsOnlyNetRaw$", "-test.v")
		cmd.Env = append(os.Environ(), second+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}

	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(status), "CapEff:\t0000000000002000\n") {
		t.Fatalf("this process has other capabilities:\n%s", status)
	}
	e := netnsEngine(t, eye0Config("192.0.2.0/29"))
	s := mustRun(t, e, sweepJob)
	mustComplete(t, s)
	if got, want := sweepRows(s), []string{row("192.0.2.1", mac(1))}; !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
	mustComplete(t, mustRun(t, e, refreshJob))
	mustComplete(t, mustRun(t, e, eye0Job(envelopev1.Method_METHOD_IPV6_PROBE)))
	mustComplete(t, mustRun(t, e, eye0Job(envelopev1.Method_METHOD_NEIGHBOR_TABLE)))
	cfg := eye0Config("192.0.2.0/29")
	cfg.Interfaces[0].Listen = allProtocols
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	untilListening(t, e)
	if err := e.Ask(t.Context(), "eye0"); err != nil {
		t.Error(err)
	}
	// The rest needs no route to be allowed to open its sockets.
	p, err := openProber(SystemClock())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.lost(); err != nil {
		t.Error(err)
	}
	if err := p.close(); err != nil {
		t.Error(err)
	}
}

// router makes the far end a router, 192.0.2.1, with a network behind it. behind gets every
// packet for that network, and returns the packets that come back.
func (f *farEnd) router(t testing.TB, behind func(ip *layers.IPv4, l gopacket.Layer) [][]byte) {
	t.Helper()
	sh(t, "ip route add 198.18.0.0/15 via 192.0.2.1")
	f.setHear(func(frame []byte) {
		if p, ok := parseARP(frame); ok {
			if p.op == arpRequest && p.targetIP == ip("192.0.2.1") {
				_ = f.conn.Send(appendARP(nil, mac(1), p.senderMAC, arpPacket{
					op: arpReply, senderMAC: mac(1), senderIP: p.targetIP, targetMAC: p.senderMAC, targetIP: p.senderIP,
				}))
			}
			return
		}
		p := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
		v4, ok := p.NetworkLayer().(*layers.IPv4)
		if !ok || len(p.Layers()) < 3 {
			return
		}
		for _, packet := range behind(v4, p.Layers()[2]) {
			back := slices.Concat(frame[6:12], frame[:6], []byte{0x08, 0x00}, packet)
			_ = f.conn.Send(back)
		}
	})
}

// packetFrom builds an IPv4 packet.
func packetFrom(from string, to net.IP, proto layers.IPProtocol, content ...gopacket.SerializableLayer) []byte {
	v4 := &layers.IPv4{Version: 4, TTL: 60, Protocol: proto, SrcIP: net.ParseIP(from).To4(), DstIP: to}
	for _, l := range content {
		if tcp, ok := l.(*layers.TCP); ok {
			_ = tcp.SetNetworkLayerForChecksum(v4)
		}
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, append([]gopacket.SerializableLayer{v4}, content...)...); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func echoAnswer(from string, v4 *layers.IPv4, echo *layers.ICMPv4) []byte {
	return packetFrom(from, v4.SrcIP, layers.IPProtocolICMPv4,
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(0, 0), Id: echo.Id, Seq: echo.Seq}, gopacket.Payload(echo.Payload))
}

// icmpAbout is an ICMP error about a TCP packet.
func icmpAbout(from string, code uint8, v4 *layers.IPv4, tcp *layers.TCP) []byte {
	return packetFrom(from, v4.SrcIP, layers.IPProtocolICMPv4,
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(3, code)}, gopacket.Payload(slices.Concat(v4.Contents, tcp.Contents[:8])))
}

func tcpAnswer(v4 *layers.IPv4, tcp *layers.TCP, reset bool) []byte {
	return packetFrom(v4.DstIP.String(), v4.SrcIP, layers.IPProtocolTCP,
		&layers.TCP{SrcPort: tcp.DstPort, DstPort: tcp.SrcPort, Seq: 1000, Ack: tcp.Seq + 1, SYN: !reset, ACK: true, RST: reset, Window: 1000})
}

func answers(s *envelopev1.SnapshotChunk) []string {
	var out []string
	for _, r := range s.GetIpSweep().GetRows() {
		a, _ := netip.AddrFromSlice(r.Ip)
		out = append(out, fmt.Sprintf("%v %v %d", a, r.Answer, r.GetTcpPort()))
	}
	return out
}

func TestNetnsIPSweep(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24")
	type probe struct {
		to     string
		port   layers.TCPPort
		closed bool // the eye closed the connection
	}
	var mu sync.Mutex
	got := map[probe]int{}
	f.router(t, func(v4 *layers.IPv4, l gopacket.Layer) [][]byte {
		to := v4.DstIP.String()
		count := func(p probe) int {
			mu.Lock()
			defer mu.Unlock()
			got[p]++
			return got[p]
		}
		one := func(b []byte) [][]byte { return [][]byte{b} }
		switch l := l.(type) {
		case *layers.ICMPv4:
			if l.TypeCode.Type() != layers.ICMPv4TypeEchoRequest {
				return nil
			}
			nth := count(probe{to: to})
			switch to {
			case "198.18.0.1", "198.18.1.1", "198.18.1.10":
				return one(echoAnswer(to, v4, l))
			case "198.18.1.8": // another host answers
				return one(echoAnswer("198.18.7.7", v4, l))
			case "198.18.1.9": // after the first TCP probe was sent
				time.AfterFunc(2300*time.Millisecond, func() {
					reply := echoAnswer(to, v4, l)
					_ = f.conn.Send(slices.Concat(eyeOf(f), reply))
				})
				return nil
			case "198.18.1.12": // the first request is lost
				if nth == 2 {
					return one(echoAnswer(to, v4, l))
				}
			case "198.18.1.13": // not what was sent
				l.Payload = []byte("another payload!")
				return one(echoAnswer(to, v4, l))
			}
		case *layers.TCP:
			if l.RST {
				count(probe{to, l.DstPort, true})
			}
			if !l.SYN {
				return nil
			}
			nth := count(probe{to: to, port: l.DstPort})
			switch to {
			case "198.18.1.2":
				if l.DstPort == 443 {
					return one(tcpAnswer(v4, l, false))
				}
			case "198.18.1.3":
				return one(tcpAnswer(v4, l, true))
			case "198.18.1.4":
				return one(icmpAbout(to, 3, v4, l))
			case "198.18.1.5": // the router refuses, and says so with the same ICMP error
				return one(icmpAbout("192.0.2.1", 3, v4, l))
			case "198.18.1.6":
				return one(icmpAbout("192.0.2.1", 1, v4, l))
			case "198.18.1.7": // prohibited by the host's own firewall
				return one(icmpAbout(to, 13, v4, l))
			case "198.18.1.11": // the first SYN is lost
				if nth == 2 {
					return one(tcpAnswer(v4, l, false))
				}
			}
		}
		return nil
	})
	cfg := routedConfig("198.18.1.0/28", 22, 443)
	cfg.Exclude = cidrs("198.18.1.10/32")
	e := netnsEngine(t, cfg)
	s := mustRun(t, e, ipSweepJob)
	mustComplete(t, s)
	want := []string{
		fmt.Sprintf("198.18.1.1 %v 0", echoReplied),
		fmt.Sprintf("198.18.1.2 %v 443", tcpConnected),
		fmt.Sprintf("198.18.1.3 %v 22", tcpReset),
		fmt.Sprintf("198.18.1.4 %v 22", portUnreachable),
		fmt.Sprintf("198.18.1.9 %v 0", echoReplied),
		fmt.Sprintf("198.18.1.11 %v 22", tcpConnected),
		fmt.Sprintf("198.18.1.12 %v 0", echoReplied),
	}
	if got := answers(s); !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if h := e.Health(); h.Jobs[0].Egress != "eye0" || !h.Conntrack.Tracked || h.Conntrack.Held == 0 || h.ConntrackErr != nil {
		t.Errorf("health %+v", h)
	}
	mu.Lock()
	defer mu.Unlock()
	for p, n := range got {
		if p.to == "198.18.1.10" {
			t.Errorf("an excluded address got %+v", p)
		}
		if n > 2 {
			t.Errorf("%+v was sent %d times", p, n)
		}
	}
	if got[probe{"198.18.1.2", 443, true}] == 0 {
		t.Error("the connection that was accepted wasn't closed with a reset")
	}
}

// eyeOf returns the start of a frame from the router to the eye.
func eyeOf(f *farEnd) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.heard {
		if macAddr(h.frame) == mac(1) {
			return slices.Concat(h.frame[6:12], h.frame[:6], []byte{0x08, 0x00})
		}
	}
	return nil
}

// An empty range that swallows everything, with the kernel's real connection tracking.
func TestNetnsBlackHole(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24")
	f.router(t, func(v4 *layers.IPv4, l gopacket.Layer) [][]byte {
		if echo, ok := l.(*layers.ICMPv4); ok && v4.DstIP.String() == "198.18.0.1" {
			return [][]byte{echoAnswer("198.18.0.1", v4, echo)}
		}
		return nil
	})
	// A namespace only tracks connections once a rule asks for it.
	sh(t, "nft add table inet track")
	sh(t, "nft add chain inet track out { type filter hook output priority 0 ; }")
	sh(t, "nft add rule inet track out ct state new accept")
	table, err := readConntrack()
	if err != nil || !table.tracked {
		t.Fatalf("connection tracking is %+v, %v", table, err)
	}
	const allowed = 300
	cfg := routedConfig("198.18.0.0/16", DefaultTCPPorts()...)
	cfg.ConntrackShare = (allowed + 0.5) / float64(table.max)
	e := netnsEngine(t, cfg)
	var stopped time.Time
	time.AfterFunc(6*time.Second, func() {
		stopped = time.Now()
		e.Stop()
	})
	done := make(chan struct{})
	most := 0
	go func() {
		defer close(done)
		for stopped := false; !stopped; {
			time.Sleep(100 * time.Millisecond)
			now, err := readConntrack()
			if err != nil {
				t.Error(err)
				return
			}
			h := e.Health()
			most = max(most, now.now)
			if h.Conntrack.Held < now.now {
				t.Errorf("the kernel has %d entries, and only %d are accounted for", now.now, h.Conntrack.Held)
			}
			stopped = !h.Configured
		}
	}()
	res, err := e.Run(t.Context(), ipSweepJob)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(stopped); took > time.Second {
		t.Errorf("it took %v to stop", took)
	}
	wantIncomplete(t, res.Snapshot, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
	<-done
	if most > allowed || most < allowed/2 {
		t.Errorf("there were up to %d entries in the table, and %d are allowed", most, allowed)
	}
}

func TestNetnsRoutes(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	layCable(t, "192.0.2.2/24")
	sh(t, "ip route add 198.18.0.0/24 via 192.0.2.1")
	e := netnsEngine(t, routedConfig("198.18.1.0/28"))
	for _, c := range []struct{ route, want string }{
		{"", "no route to 198.18.1.1"},
		{"ip route replace blackhole 198.18.1.0/24", "no route to 198.18.1.1"},
		{"ip route replace unreachable 198.18.1.0/24", "no route to 198.18.1.1"},
		{"ip route replace local 198.18.1.0/24 dev lo", "no route to 198.18.1.1"},
	} {
		if c.route != "" {
			sh(t, c.route)
		}
		s := mustRun(t, e, ipSweepJob)
		wantIncomplete(t, s, byNoRoute)
		if msg := s.Header.Errors[0].Message; !strings.Contains(msg, c.want) {
			t.Errorf("after %q: %s", c.route, msg)
		}
	}
}

// realHost puts the far end of the cable into a namespace of its own, where a real kernel
// answers for the addresses. It returns a function that runs a command there.
func realHost(t testing.TB, addrs ...string) (far func(line string) string) {
	t.Helper()
	sleeper := exec.CommandContext(t.Context(), "sleep", "600")
	sleeper.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = sleeper.Process.Kill()
		_ = sleeper.Wait()
	})
	pid := strconv.Itoa(sleeper.Process.Pid)
	far = func(line string) string { return sh(t, "nsenter -t "+pid+" -n "+line) }

	sh(t, "ip link set lo up")
	sh(t, "ip link add eye0 type veth peer name far0 netns "+pid)
	sh(t, "ip link set eye0 addrgenmode none")
	far("ip link set far0 addrgenmode none")
	add := func(run func(string) string, addr, dev string) {
		line := "ip addr add " + addr + " dev " + dev
		if strings.Contains(addr, ":") {
			line += " nodad" // or it couldn't be used for a second
		}
		run(line)
	}
	for _, a := range []string{"192.0.2.2/24", "2001:db8::2/64", "fe80::2/64"} {
		add(func(line string) string { return sh(t, line) }, a, "eye0")
	}
	for _, a := range addrs {
		add(far, a, "far0")
	}
	sh(t, "ip link set eye0 up")
	far("ip link set far0 up")
	waitUntilReady(t, "eye0")
	return far
}

func farMAC(t testing.TB, far func(string) string) macAddr {
	t.Helper()
	fields := strings.Fields(far("ip -br link show far0"))
	m, err := net.ParseMAC(fields[2])
	if err != nil {
		t.Fatal(err)
	}
	return macAddr(m)
}

func eye0Job(m envelopev1.Method) Job { return Job{Method: m, Interface: "eye0"} }

func TestNetnsIPv6Probe(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := realHost(t, "fe80::1/64", "2001:db8::1/64", "2001:db8:1::1/64")
	m := farMAC(t, far)
	e := netnsEngine(t, eye0Config("192.0.2.0/24"))
	s := mustRun(t, e, eye0Job(envelopev1.Method_METHOD_IPV6_PROBE))
	mustComplete(t, s)
	want := []string{row6("2001:db8::1", m, "echo"), row6("fe80::1", m, "echo")}
	if got := ipv6Rows(s); !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}

	// Now the host drops echo requests, as many do. The eye asks for the addresses it knows,
	// and one more that it has heard of.
	far("nft add table ip6 quiet")
	far("nft add chain ip6 quiet in { type filter hook input priority 0 ; }")
	far("nft add rule ip6 quiet in icmpv6 type echo-request drop")
	e.known.heard("eye0", arpPair{ip("2001:db8:1::1"), m})
	e.known.heard("eye0", arpPair{ip("2001:db8::9"), m})
	s = mustRun(t, e, eye0Job(envelopev1.Method_METHOD_IPV6_PROBE))
	mustComplete(t, s)
	want = []string{row6("2001:db8::1", m, "solicitation"), row6("2001:db8:1::1", m, "solicitation"), row6("fe80::1", m, "solicitation")}
	if got := ipv6Rows(s); !slices.Equal(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
}

func TestNetnsNeighborTable(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := realHost(t, "192.0.2.1/24", "192.0.2.7/24", "2001:db8::1/64")
	m := farMAC(t, far)
	// This host asks for one of the far addresses, and gets an answer.
	conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", "192.0.2.1:9")
	if err == nil {
		_ = conn.Close()
	}
	asked := time.Now()
	sh(t, "ip neigh add 192.0.2.50 lladdr 02:00:5e:00:53:50 dev eye0 nud permanent")
	// It has only heard of this one. That's how the kernel notes it.
	sh(t, "ip neigh add 192.0.2.7 lladdr "+m.String()+" dev eye0 nud stale")
	s := mustRun(t, netnsEngine(t, eye0Config("192.0.2.0/24")), eye0Job(envelopev1.Method_METHOD_NEIGHBOR_TABLE))
	mustComplete(t, s)
	got := map[string]*envelopev1.NeighborTableRow{}
	for _, r := range s.GetNeighborTable().Rows {
		a, _ := netip.AddrFromSlice(r.Ip)
		got[a.String()] = r
	}
	if r := got["192.0.2.1"]; r == nil || macAddr(r.Mac) != m || r.State != envelopev1.NeighborState_NEIGHBOR_STATE_REACHABLE ||
		r.ConfirmedAt == nil || asked.Sub(r.ConfirmedAt.AsTime()).Abs() > time.Second {
		t.Errorf("the neighbor that answered: %v", r)
	}
	if r := got["192.0.2.7"]; r == nil || macAddr(r.Mac) != m || r.State != envelopev1.NeighborState_NEIGHBOR_STATE_STALE || r.ConfirmedAt != nil {
		t.Errorf("the neighbor that was only heard of: %v", r)
	}
	if r := got["192.0.2.50"]; r == nil || r.State != envelopev1.NeighborState_NEIGHBOR_STATE_PERMANENT || r.ConfirmedAt != nil {
		t.Errorf("the entry made by hand: %v", r)
	}
}

func untilListening(t testing.TB, e *Engine) {
	t.Helper()
	for range 500 {
		if h := e.Health().Listeners; len(h) > 0 && h[0].Listening {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("it doesn't listen: %+v", e.Health().Listeners)
}

// What an eye sends that's only to listen, on a real interface, whatever it hears: nothing but which multicast
// groups it wants, which switches have to know. One that may ask does ask for a printer whose announcement
// runs out.
func TestNetnsAQuietEyeOnlyJoinsItsGroups(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24", "2001:db8::2/64")
	sent := func() map[string]int { // since the last setHear
		f.mu.Lock()
		defer f.mu.Unlock()
		kinds := map[string]int{}
		for _, h := range f.heard {
			kinds[describe(h.frame)]++
		}
		return kinds
	}
	// The kernel sends something by itself, such as when it looks for routers.
	f.setHear(nil)
	time.Sleep(8 * time.Second)
	kernel := sent()
	t.Logf("without an eye, the host sent %v", kernel)

	printer := udpFrame(mac(9), "192.0.2.9:5353", "224.0.0.251:5353", mdnsPacket(true, strings.Replace(ippService, " 120 ", " 5 ", 1)))
	for _, quiet := range []bool{false, true} {
		cfg := eye0Config("192.0.2.0/24")
		cfg.Interfaces[0].Listen, cfg.Interfaces[0].Quiet = allProtocols, quiet
		f.setHear(nil)
		var reported atomic.Int32
		e := netnsListener(t, cfg, func(Event) { reported.Add(1) })
		untilListening(t, e)
		for _, p := range allProtocols {
			if err := f.conn.Send(samples()[p]); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.conn.Send(printer); err != nil {
			t.Fatal(err)
		}
		time.Sleep(7 * time.Second)
		e.Stop()
		time.Sleep(200 * time.Millisecond)
		got := sent()
		t.Logf("quiet %t: it sent %v, and reported %d events", quiet, got, reported.Load())
		if int(reported.Load()) <= len(allProtocols) {
			t.Errorf("quiet %t: it only reported %d events", quiet, reported.Load())
		}
		if got["an mDNS question"] > 0 == quiet {
			t.Errorf("quiet %t: it asked %d times for the printer's service", quiet, got["an mDNS question"])
		}
		for kind := range got {
			if quiet && kind != "IGMP" && kind != "MLD" && kernel[kind] == 0 {
				t.Errorf("an eye that's only to listen sent %s", kind)
			}
		}
	}
}

// describe says what kind of frame something is.
func describe(frame []byte) string {
	switch etherType := binary.BigEndian.Uint16(frame[12:]); {
	case etherType == 0x0806:
		return "ARP"
	case etherType == 0x0800 && frame[23] == 2:
		return "IGMP"
	case etherType == 0x86dd && frame[20] == 0 && frame[54] == 58 && (frame[62] == 143 || frame[62] == 131 || frame[62] == 132): // after the hop-by-hop options
		return "MLD"
	case etherType == 0x86dd && frame[20] == 58:
		return fmt.Sprintf("ICMPv6 of type %d", frame[54])
	}
	if _, dst, _, ok := parseUDP(frame); ok {
		if dst == mdnsGroup4 || dst == mdnsGroup6 {
			return "an mDNS question"
		}
		return "UDP to " + dst.String()
	}
	return fmt.Sprintf("% x", frame[:min(len(frame), 64)])
}

func TestNetnsListening(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	f := layCable(t, "192.0.2.2/24", "2001:db8::2/64")
	cfg := eye0Config("192.0.2.0/24")
	cfg.Interfaces[0].Listen = allProtocols
	events := make(chan Event, 1000)
	e := netnsListener(t, cfg, func(ev Event) { events <- ev })
	untilListening(t, e)

	groups := sh(t, "ip maddr show dev eye0")
	for _, g := range []string{"01:80:c2:00:00:0e", "01:00:0c:cc:cc:cc", "224.0.0.251", "239.255.255.250", "ff02::fb", "ff02::c", "ff02::1:2"} {
		if !strings.Contains(groups, g) {
			t.Errorf("it isn't in %s:\n%s", g, groups)
		}
	}

	next := func(what string) *envelopev1.PassiveEvent {
		t.Helper()
		select {
		case ev := <-events:
			return ev.Event
		case <-time.After(5 * time.Second):
			t.Fatalf("no event for %s; health %+v", what, e.Health().Listeners)
			return nil
		}
	}
	tagged := samples()[onARP]
	tagged = slices.Concat(tagged[:12], []byte{0x81, 0, 0, 30}, tagged[12:])
	for _, p := range allProtocols {
		// The same frame from another VLAN comes first, and must not be heard.
		if err := f.conn.Send(tagged); err != nil {
			t.Fatal(err)
		}
		if err := f.conn.Send(samples()[p]); err != nil {
			t.Fatal(err)
		}
		if got := next(p.String()); got.Protocol != p || macAddr(got.Source.Mac) != mac(9) {
			t.Errorf("a frame of %v was reported as %v", p, got)
		}
	}
	if got := e.Health().Listeners[0]; got.Frames != uint64(len(allProtocols)) || got.Dropped != 0 {
		t.Errorf("health %+v", got)
	}

	// A device answers a search from a port of its own.
	f.setHear(func(frame []byte) {
		src, dst, _, ok := parseUDP(frame)
		if !ok || dst != ssdpGroup {
			return
		}
		answer := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=100\r\nST: upnp:rootdevice\r\nUSN: uuid:2::upnp:rootdevice\r\n\r\n"
		_ = f.conn.Send(appendUDP(nil, mac(9), macAddr(frame[6:]), addrPort("192.0.2.9:50123"), src, 64, []byte(answer)))
	})
	if err := e.Ask(t.Context(), "eye0"); err != nil {
		t.Fatal(err)
	}
	if got := next("the answer to a search"); got.GetSsdp().GetType() != envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH_RESPONSE {
		t.Errorf("the answer to a search was reported as %v", got)
	}
	time.Sleep(200 * time.Millisecond)
	f.mu.Lock()
	for _, h := range f.heard {
		if h.frame[12] == 0x08 && h.frame[13] == 0 && h.frame[23] == 1 {
			t.Errorf("the host answered with ICMP: % x", h.frame)
		}
	}
	f.mu.Unlock()

	at := time.Now()
	e.Stop()
	if took := time.Since(at); took > time.Second {
		t.Errorf("it took %v to stop", took)
	}
	if groups := sh(t, "ip maddr show dev eye0"); strings.Contains(groups, "239.255.255.250") || strings.Contains(groups, "01:80:c2:00:00:0e") {
		t.Errorf("it's still in its groups after it stopped:\n%s", groups)
	}
}
