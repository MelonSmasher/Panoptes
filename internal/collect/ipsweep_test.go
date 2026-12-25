package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	echoReplied     = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY
	tcpConnected    = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED
	tcpReset        = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_RESET
	portUnreachable = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_PORT_UNREACHABLE

	byPath    = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_PATH
	byNoRoute = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE
)

// farHost is a host in a routed range.
type farHost struct {
	echo      bool
	echoDelay time.Duration
	deaf      int // how many echo requests it misses first
	ports     map[uint16]envelopev1.IpSweepAnswer
	portDelay time.Duration
}

// A routedNet is a simulated routed network, with the host's connection tracking table in
// between. It runs on the clock of a synctest bubble.
type routedNet struct {
	mu      sync.Mutex
	hosts   map[netip.Addr]*farHost
	others  func(netip.Addr) *farHost // for addresses that aren't in hosts
	waiting map[netip.Addr]chan echoReply
	unsent  map[netip.Addr]error
	lostN   uint32

	sent    []sentProbe
	probers int // open ones

	table   conntrackTable
	entries []time.Time // when the entries of the eye's probes end
	most    int         // the most of them there were at once
}

type sentProbe struct {
	to   netip.Addr
	port uint16 // 0 for an echo request
	at   time.Time
}

func newRoutedNet(hosts map[string]*farHost) *routedNet {
	n := &routedNet{
		hosts: map[netip.Addr]*farHost{ip("198.18.0.1"): {echo: true}}, waiting: map[netip.Addr]chan echoReply{},
		table: conntrackTable{tracked: true, max: 262144, synTimeout: 120 * time.Second, icmpTimeout: 30 * time.Second},
	}
	for a, h := range hosts {
		n.hosts[ip(a)] = h
	}
	return n
}

func (n *routedNet) find(a netip.Addr) *farHost {
	if h := n.hosts[a]; h != nil {
		return h
	}
	if n.others != nil {
		return n.others(a)
	}
	return nil
}

// send notes a packet, and the entry that it makes or keeps in the table. Called with mu held.
func (n *routedNet) send(to netip.Addr, port uint16, entry *int) {
	now := time.Now()
	n.sent = append(n.sent, sentProbe{to, port, now})
	timeout := n.table.synTimeout
	if port == 0 {
		timeout = n.table.icmpTimeout
	}
	if *entry < 0 {
		*entry = len(n.entries)
		n.entries = append(n.entries, time.Time{})
	}
	n.entries[*entry] = now.Add(timeout)
	n.most = max(n.most, n.live())
}

func (n *routedNet) live() int {
	live, now := 0, time.Now()
	for _, end := range n.entries {
		if end.After(now) {
			live++
		}
	}
	return live
}

func (n *routedNet) conntrack() (conntrackTable, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	t := n.table
	t.now += n.live()
	return t, nil
}

func (n *routedNet) replies(from netip.Addr) (<-chan echoReply, func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.waiting[from] != nil {
		panic("two probes of one address at the same time")
	}
	c := make(chan echoReply, 1)
	n.waiting[from] = c
	return c, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		delete(n.waiting, from)
	}
}

func (n *routedNet) echo(to netip.Addr, seq uint16) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.unsent[to]; err != nil {
		return err
	}
	entry := -1
	n.send(to, 0, &entry)
	h := n.find(to)
	if h == nil || !h.echo {
		return nil
	}
	if h.deaf > 0 {
		h.deaf--
		return nil
	}
	time.AfterFunc(h.echoDelay, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		select {
		case n.waiting[to] <- echoReply{seq, time.Now()}:
		default:
		}
	})
	return nil
}

func (n *routedNet) connect(ctx context.Context, to netip.AddrPort) (envelopev1.IpSweepAnswer, error) {
	n.mu.Lock()
	if err := n.unsent[to.Addr()]; err != nil {
		defer n.mu.Unlock()
		return noAnswer, err
	}
	entry := -1
	n.send(to.Addr(), to.Port(), &entry)
	answer, delay := noAnswer, connectWait
	if h := n.find(to.Addr()); h != nil && h.ports[to.Port()] != noAnswer {
		answer, delay = h.ports[to.Port()], h.portDelay
	}
	n.mu.Unlock()
	if delay > time.Second { // the kernel tries again
		if err := sleep(ctx, SystemClock(), time.Second); err != nil {
			return noAnswer, err
		}
		n.mu.Lock()
		n.send(to.Addr(), to.Port(), &entry)
		n.mu.Unlock()
		delay -= time.Second
	}
	return answer, sleep(ctx, SystemClock(), delay)
}

func (n *routedNet) lost() (uint32, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lostN, nil
}

func (n *routedNet) close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.probers--
	return nil
}

func (n *routedNet) packets() []time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	var at []time.Time
	for _, s := range n.sent {
		at = append(at, s.at)
	}
	return at
}

var ipSweepJob = Job{Method: envelopev1.Method_METHOD_IP_SWEEP, Range: "r1"}

func routedConfig(prefix string, ports ...uint16) Config {
	return Config{
		Version:    7,
		OwnedSpace: cidrs("198.18.0.0/15"),
		Ranges: []Range{{
			ID: "r1", AddressSpaceID: testSpace, Prefix: cidr(prefix), Anchor: ip("198.18.0.1"), TCPPorts: ports,
		}},
	}
}

func routedEngine(t testing.TB, n *routedNet, cfg Config) *Engine {
	t.Helper()
	e := newTestEngine(t, &wire{}, cfg)
	e.route = func(netip.Addr) (int, error) { return 5, nil }
	e.entries.read = n.conntrack
	e.openProber = func(Clock) (prober, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.probers++
		return n, nil
	}
	return e
}

func ipRows(s *envelopev1.SnapshotChunk) []string {
	var out []string
	for _, r := range s.GetIpSweep().GetRows() {
		a, _ := netip.AddrFromSlice(r.Ip)
		out = append(out, fmt.Sprintf("%v %v %d %v", a, r.Answer, r.GetTcpPort(), r.RoundTrip.AsDuration()))
	}
	return out
}

func answerRow(a string, answer envelopev1.IpSweepAnswer, port int, rtt time.Duration) string {
	return fmt.Sprintf("%s %v %d %v", a, answer, port, rtt)
}

func TestIPSweepReportsTheFirstAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(map[string]*farHost{
			"198.18.1.1": {echo: true, echoDelay: 40 * time.Millisecond, ports: map[uint16]envelopev1.IpSweepAnswer{22: tcpConnected}},
			"198.18.1.2": {ports: map[uint16]envelopev1.IpSweepAnswer{443: tcpConnected}, portDelay: 30 * time.Millisecond},
			"198.18.1.3": {ports: map[uint16]envelopev1.IpSweepAnswer{22: tcpReset, 443: tcpConnected}},
			"198.18.1.4": {ports: map[uint16]envelopev1.IpSweepAnswer{443: portUnreachable}},
			"198.18.1.5": {echo: true, deaf: 1, echoDelay: 5 * time.Millisecond},         // answers the retry
			"198.18.1.6": {echo: true, echoDelay: 3 * time.Second},                       // slow to wake up
			"198.18.1.7": {ports: map[uint16]envelopev1.IpSweepAnswer{80: noAnswer}},     // silent
			"198.18.1.8": {ports: map[uint16]envelopev1.IpSweepAnswer{25: tcpConnected}}, // not a port that's tried
			"198.18.1.9": {ports: map[uint16]envelopev1.IpSweepAnswer{443: tcpConnected}, portDelay: 1500 * time.Millisecond},
		})
		e := routedEngine(t, n, routedConfig("198.18.1.0/28", 22, 443))
		s := mustRun(t, e, ipSweepJob)
		mustComplete(t, s)
		want := []string{
			answerRow("198.18.1.1", echoReplied, 0, 40*time.Millisecond),
			answerRow("198.18.1.2", tcpConnected, 443, 30*time.Millisecond),
			answerRow("198.18.1.3", tcpReset, 22, 0),
			answerRow("198.18.1.4", portUnreachable, 443, 0),
			answerRow("198.18.1.5", echoReplied, 0, 5*time.Millisecond),
			answerRow("198.18.1.6", echoReplied, 0, 3*time.Second),
			answerRow("198.18.1.9", tcpConnected, 443, 1500*time.Millisecond),
		}
		if got := ipRows(s); !slices.Equal(got, want) {
			t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		run := s.Header.IpSweepRun
		if !slices.Equal(run.TcpPorts, []uint32{22, 443}) || run.BlanketResponder || !run.PathCheck.AnsweredAtStart ||
			!run.PathCheck.AnsweredAtEnd || !bytes.Equal(run.PathCheck.AnchorIp, []byte{198, 18, 0, 1}) {
			t.Errorf("the run: %v", run)
		}
		if r := s.Header.Target.GetRange(); r.InterfaceName != nil || len(r.Skipped) != 0 {
			t.Errorf("the target: %v", r)
		}
		if n.probers != 0 {
			t.Errorf("%d probers are still open", n.probers)
		}
		// Once an address has answered, nothing more is sent to it.
		ports := map[string][]uint16{}
		for _, p := range n.sent {
			ports[p.to.String()] = append(ports[p.to.String()], p.port)
		}
		for a, want := range map[string][]uint16{
			"198.18.0.1": {0, 0}, // the anchor, before and after
			"198.18.1.1": {0}, "198.18.1.2": {0, 0, 22, 22, 443}, "198.18.1.3": {0, 0, 22}, "198.18.1.5": {0, 0},
			"198.18.1.7": {0, 0, 22, 22, 443, 443}, // each probe has a retry
		} {
			if !slices.Equal(ports[a], want) {
				t.Errorf("%s got %v, want %v", a, ports[a], want)
			}
		}
	})
}

func TestIPSweepWithoutPortsOnlySendsEchoRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		s := mustRun(t, routedEngine(t, n, routedConfig("198.18.1.0/28")), ipSweepJob)
		mustComplete(t, s)
		if s.GetIpSweep() == nil || len(s.GetIpSweep().Rows) > 0 || len(s.Header.IpSweepRun.TcpPorts) > 0 {
			t.Errorf("snapshot %v", s)
		}
		if len(n.sent) != 2+2*14 || slices.ContainsFunc(n.sent, func(p sentProbe) bool { return p.port != 0 }) {
			t.Errorf("sent %v", n.sent)
		}
	})
}

func TestPathCheck(t *testing.T) {
	anchor := ip("198.18.0.1")
	t.Run("the anchor is silent at the start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newRoutedNet(map[string]*farHost{"198.18.1.1": {echo: true}})
			n.hosts[anchor] = nil
			s := mustRun(t, routedEngine(t, n, routedConfig("198.18.1.0/28", 22)), ipSweepJob)
			wantIncomplete(t, s, byPath)
			if c := s.Header.IpSweepRun.PathCheck; c.AnsweredAtStart || c.AnsweredAtEnd {
				t.Errorf("path check %v", c)
			}
			if slices.ContainsFunc(n.sent, func(p sentProbe) bool { return p.to != anchor }) {
				t.Error("the range was swept anyway")
			}
		})
	})
	t.Run("the anchor only answers over TCP", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newRoutedNet(nil)
			n.hosts[anchor] = &farHost{ports: map[uint16]envelopev1.IpSweepAnswer{443: tcpConnected}}
			mustComplete(t, mustRun(t, routedEngine(t, n, routedConfig("198.18.1.0/28", 22, 443)), ipSweepJob))
		})
	})
	t.Run("the anchor is silent at the end", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newRoutedNet(map[string]*farHost{"198.18.1.1": {echo: true}})
			time.AfterFunc(time.Second, func() {
				n.mu.Lock()
				defer n.mu.Unlock()
				n.hosts[anchor] = nil
			})
			s := mustRun(t, routedEngine(t, n, routedConfig("198.18.1.0/28", 22)), ipSweepJob)
			wantIncomplete(t, s, byPath)
			if c := s.Header.IpSweepRun.PathCheck; !c.AnsweredAtStart || c.AnsweredAtEnd {
				t.Errorf("path check %v", c)
			}
			// It's still evidence that the host is there.
			if got := ipRows(s); len(got) != 1 {
				t.Errorf("rows %q", got)
			}
		})
	})
}

func TestPathCheckNoticesACollapse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		alive := func(count int) {
			clear(n.hosts)
			n.hosts[ip("198.18.0.1")] = &farHost{echo: true}
			for i := range count {
				n.hosts[netip.AddrFrom4([4]byte{198, 18, 1, byte(i + 1)})] = &farHost{echo: true}
			}
		}
		e := routedEngine(t, n, routedConfig("198.18.1.0/24"))
		sweep := func() *envelopev1.SnapshotChunk { return mustRun(t, e, ipSweepJob) }

		alive(7)
		mustComplete(t, sweep())
		alive(0)
		mustComplete(t, sweep()) // 7 hosts are too few to say anything
		alive(40)
		mustComplete(t, sweep())
		alive(10)
		mustComplete(t, sweep())
		alive(40)
		mustComplete(t, sweep())
		alive(9)
		s := sweep()
		wantIncomplete(t, s, byPath)
		if c := s.Header.IpSweepRun.PathCheck; !c.AnsweredAtStart || !c.AnsweredAtEnd {
			t.Errorf("the anchor answered both times, and the check says %v", c)
		}
		if len(s.GetIpSweep().Rows) != 9 {
			t.Errorf("%d rows, want 9", len(s.GetIpSweep().Rows))
		}
		// A collapsed sweep isn't what the next one is compared with.
		wantIncomplete(t, sweep(), byPath)
		// Excluded addresses don't count as gone.
		cfg := routedConfig("198.18.1.0/24")
		cfg.Exclude = cidrs("198.18.1.16/28", "198.18.1.32/28")
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		mustComplete(t, sweep())
		alive(1)
		wantIncomplete(t, sweep(), byPath)
		// After a day, it's what the range looks like now.
		time.Sleep(collapseMemory)
		mustComplete(t, sweep())
		mustComplete(t, sweep())
	})
}

func TestBlanketResponder(t *testing.T) {
	rows := func(count int, answer envelopev1.IpSweepAnswer, port uint32) []*envelopev1.IpSweepRow {
		var out []*envelopev1.IpSweepRow
		for range count {
			r := &envelopev1.IpSweepRow{Answer: answer}
			if port != 0 {
				r.TcpPort = &port
			}
			out = append(out, r)
		}
		return out
	}
	for name, c := range map[string]struct {
		prefix string
		probed int
		rows   []*envelopev1.IpSweepRow
		want   bool
	}{
		"nothing answers":                     {"198.18.1.0/24", 254, nil, false},
		"everything accepts port 22":          {"198.18.1.0/24", 254, rows(254, tcpConnected, 22), true},
		"nearly everything does":              {"198.18.1.0/24", 254, rows(230, tcpConnected, 22), true},
		"everything answers in its own way":   {"198.18.1.0/24", 254, append(rows(100, echoReplied, 0), rows(154, tcpReset, 443)...), true},
		"most of it resets port 22":           {"198.18.1.0/24", 254, rows(200, tcpReset, 22), true},
		"most of it answers echo requests":    {"198.18.1.0/24", 254, rows(200, echoReplied, 0), false},
		"most of it answers on some port":     {"198.18.1.0/24", 254, append(rows(100, tcpReset, 22), rows(100, tcpReset, 80)...), false},
		"most of it answers port 22 somehow":  {"198.18.1.0/24", 254, append(rows(100, tcpReset, 22), rows(100, tcpConnected, 22)...), false},
		"half of it accepts port 22":          {"198.18.1.0/24", 254, rows(127, tcpConnected, 22), false},
		"16 addresses":                        {"198.18.1.0/28", 14, rows(14, tcpConnected, 22), true},
		"a small range":                       {"198.18.1.0/29", 6, rows(6, tcpConnected, 22), false},
		"a range where most of it is skipped": {"198.18.1.0/24", 5, rows(5, tcpConnected, 22), false},
	} {
		if got := blanketResponder(cidr(c.prefix), c.probed, c.rows); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestBlanketResponderIsFlaggedUntilAWholeSweepSaysOtherwise(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		firewall := &farHost{ports: map[uint16]envelopev1.IpSweepAnswer{443: tcpConnected}}
		n.others = func(netip.Addr) *farHost { return firewall }
		e := routedEngine(t, n, routedConfig("198.18.1.0/26", 443))
		flagged := func() bool {
			s := mustRun(t, e, ipSweepJob)
			h := e.Health().Jobs[0]
			if h.BlanketResponder != s.Header.IpSweepRun.BlanketResponder {
				t.Errorf("health %+v disagrees with the snapshot", h)
			}
			return h.BlanketResponder
		}
		if !flagged() {
			t.Error("a firewall that answers for everything isn't flagged")
		}
		n.others = nil
		n.hosts[ip("198.18.0.1")] = nil
		if !flagged() {
			t.Error("a sweep that couldn't tell took the flag away")
		}
		// The firewall doesn't answer any more, and most of the range falls silent with it. That's
		// no sign of a broken path.
		n.hosts[ip("198.18.0.1")] = &farHost{echo: true}
		n.hosts[ip("198.18.1.1")] = &farHost{echo: true}
		if flagged() {
			t.Error("an ordinary range is flagged")
		}
		if h := e.Health().Jobs[0]; !h.Complete {
			t.Errorf("the first ordinary sweep isn't complete: %v", h.Errors)
		}
	})
}

// A sweep that can't tell goes by what's known: a firewall that answered for the whole range last time still does, and
// so its few answers don't have anybody look for names. Whoever answers an echo request is a host all the same.
func TestNobodyLooksForNamesBehindAFirewallAfterHalfASweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(map[string]*farHost{"198.18.1.5": {echo: true}})
		firewall := &farHost{ports: map[uint16]envelopev1.IpSweepAnswer{443: tcpConnected}}
		n.others = func(netip.Addr) *farHost { return firewall }
		e := routedEngine(t, n, routedConfig("198.18.1.0/26", 443))
		if s := mustRun(t, e, ipSweepJob); !s.Header.IpSweepRun.BlanketResponder {
			t.Fatal("a firewall that answers for everything isn't flagged")
		}
		n.unsent = map[netip.Addr]error{}
		for a := range hosts(cidr("198.18.1.0/26")) {
			if a.Compare(ip("198.18.1.6")) > 0 {
				n.unsent[a] = unix.ENETUNREACH
			}
		}
		if s := mustRun(t, e, ipSweepJob); s.Header.Complete || len(s.GetIpSweep().Rows) != 6 || !s.Header.IpSweepRun.BlanketResponder {
			t.Fatalf("half a sweep: complete %v, %d rows, %+v", s.Header.Complete, len(s.GetIpSweep().Rows), s.Header.IpSweepRun)
		}
		var found []string
		for _, p := range e.names.places {
			for a := range p.addrs {
				found = append(found, a.String())
			}
		}
		if !slices.Equal(found, []string{"198.18.1.5"}) {
			t.Errorf("names are looked up for %v", found)
		}
	})
}

func TestIPSweepNeedsARoute(t *testing.T) {
	for name, change := range map[string]func(*Engine){
		"there's none": func(e *Engine) {
			e.route = func(netip.Addr) (int, error) { return 0, unix.ENETUNREACH }
		},
		"only the anchor has one": func(e *Engine) {
			e.route = func(a netip.Addr) (int, error) {
				if a == ip("198.18.0.1") {
					return 5, nil
				}
				return 0, unix.EHOSTUNREACH
			}
		},
		"through an interface that isn't there": func(e *Engine) {
			e.route = func(netip.Addr) (int, error) { return 99, nil }
		},
		"to containers": func(e *Engine) {
			e.host = func() (hostState, error) {
				h := testHost()
				h.links[1].kind = "veth"
				return h, nil
			}
		},
		"the range is attached": func(e *Engine) {
			e.host = func() (hostState, error) {
				h := testHost()
				h.links[1].addrs = cidrs("198.18.1.9/30")
				return h, nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newRoutedNet(nil)
				e := routedEngine(t, n, routedConfig("198.18.1.0/28", 22))
				change(e)
				s := mustRun(t, e, ipSweepJob)
				wantIncomplete(t, s, byNoRoute)
				if len(n.sent) > 0 || s.GetIpSweep() == nil || s.Header.IpSweepRun.PathCheck == nil {
					t.Errorf("sent %v, snapshot %v", n.sent, s)
				}
			})
		})
	}
}

func TestIPSweepReportsWhatItCouldNotSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(map[string]*farHost{"198.18.1.9": {echo: true}})
		n.unsent = map[netip.Addr]error{ip("198.18.1.3"): unix.EHOSTUNREACH, ip("198.18.1.4"): unix.EHOSTUNREACH}
		e := routedEngine(t, n, routedConfig("198.18.1.0/28", 22))
		s := mustRun(t, e, ipSweepJob)
		wantIncomplete(t, s, byNoRoute)
		if got := s.Header.Errors[0].GetSubject(); got != "198.18.1.3" && got != "198.18.1.4" {
			t.Errorf("the error is about %q", got)
		}
		if len(ipRows(s)) != 1 || e.Health().Jobs[0].Egress != testLink {
			t.Errorf("rows %q, health %+v", ipRows(s), e.Health())
		}
		n.unsent = map[netip.Addr]error{ip("198.18.0.1"): unix.EACCES}
		wantIncomplete(t, mustRun(t, e, ipSweepJob), byNoRoute)
	})
}

func TestIPSweepThatMissedICMPMessagesIsIncomplete(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		n.lostN = 2
		wantIncomplete(t, mustRun(t, routedEngine(t, n, routedConfig("198.18.1.0/28")), ipSweepJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL)
	})
}

// Docker takes networks for itself that can be somebody's real ones too. Then the eye says which one is in the way,
// and tries again soon, instead of saying only that the anchor is excluded.
func TestARangeAmongTheHostsOwnContainers(t *testing.T) {
	const bridge = "br-0123456789ab"
	for name, tt := range map[string]struct {
		network string // of the containers
		says    string
		whole   bool // the run fails because of it
	}{
		"the anchor and the range":  {"198.18.0.1/20", "the anchor 198.18.0.1 is in 198.18.0.0/20, a network of containers on the eye's own host (br-0123456789ab)", true},
		"only the anchor":           {"198.18.0.129/24", "the anchor 198.18.0.1 is in 198.18.0.0/24", true},
		"exactly the range":         {"198.18.1.1/24", "all of 198.18.1.0/24 is in 198.18.1.0/24", true},
		"a part of the range":       {"198.18.1.65/26", "198.18.1.64/26 is left out: it's a network of containers", false},
		"somewhere else altogether": {"172.17.0.1/16", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := newRoutedNet(map[string]*farHost{"198.18.1.9": {echo: true}, "198.18.1.70": {echo: true}})
				e := routedEngine(t, n, routedConfig("198.18.1.0/24"))
				host := testHost()
				host.links = append(host.links, hostLink{index: 77, name: bridge, kind: "bridge", addrs: cidrs(tt.network)})
				e.host = func() (hostState, error) { return host, nil }
				s := mustRun(t, e, ipSweepJob)
				var said []string
				for _, err := range s.GetHeader().GetErrors() {
					said = append(said, err.GetMessage())
					if err.GetCode() != byNoRoute { // it's what the eye tries again after a minute for
						t.Errorf("the code is %v", err.GetCode())
					}
				}
				if (len(said) > 0) != (tt.says != "") || !strings.Contains(strings.Join(said, " "), tt.says) || tt.says != "" && !strings.Contains(said[0], "default-address-pools") {
					t.Errorf("it says %q, want %q", said, tt.says)
				}
				if s.GetHeader().GetComplete() == tt.whole {
					t.Errorf("complete: %v", !tt.whole)
				}
				if tt.whole && len(n.sent) > 0 {
					t.Errorf("sent %v", n.sent)
				}
			})
		})
	}
}

func TestIPSweepWithAnExcludedAnchorSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		cfg := routedConfig("198.18.1.0/28")
		cfg.Exclude = cidrs("198.18.0.0/24")
		s := mustRun(t, routedEngine(t, n, cfg), ipSweepJob)
		wantIncomplete(t, s, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL)
		if len(n.sent) > 0 {
			t.Errorf("sent %v", n.sent)
		}
	})
}

// An empty range that swallows every probe is the worst case for the connection tracking
// table: nothing ever ends an entry early.
func TestBlackHoleLeavesRoomInTheConntrackTable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		n.table.max, n.table.now = 10000, 2000
		cfg := routedConfig("198.18.16.0/22", DefaultTCPPorts()...)
		cfg.ConntrackShare = 0.1
		e := routedEngine(t, n, cfg)
		stop := make(chan struct{})
		var health sync.WaitGroup
		health.Go(func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(7 * time.Second):
				}
				// In this order, because the sweep goes on in between. It holds an entry before it
				// sends the probe, so what's there now is held, and what comes after only adds to
				// that.
				n.mu.Lock()
				live := n.live()
				n.mu.Unlock()
				c := e.Health().Conntrack
				if c.Held < live {
					t.Errorf("health says that %d entries are held, and there are %d", c.Held, live)
				}
				if !c.Tracked || c.Max != 10000 || c.Used < 2000 || c.Allowed > 800 {
					t.Errorf("health %+v", c)
				}
			}
		})
		mustComplete(t, mustRun(t, e, ipSweepJob))
		close(stop)
		health.Wait()
		if n.most > 800 {
			t.Errorf("there were %d entries at once, and only 800 are allowed", n.most)
		}
		if n.most < 600 {
			t.Errorf("there were never more than %d entries, so the sweep was slower than it had to be", n.most)
		}
	})
}

func TestIPSweepWaitsWhileTheTableIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		n.table.now = n.table.max
		e := routedEngine(t, n, routedConfig("198.18.1.0/28"))
		time.AfterFunc(time.Minute, func() {
			n.mu.Lock()
			defer n.mu.Unlock()
			if len(n.sent) > 0 {
				t.Error("something was sent while the table was full")
			}
			n.table.now = 0
		})
		mustComplete(t, mustRun(t, e, ipSweepJob))
	})
}

func TestIPSweepNeedsToKnowHowFullTheTableIs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		e := routedEngine(t, n, routedConfig("198.18.1.0/28"))
		e.entries.read = func() (conntrackTable, error) { return conntrackTable{}, errors.New("unreadable") }
		wantIncomplete(t, mustRun(t, e, ipSweepJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL)
		if len(n.sent) > 0 || e.Health().ConntrackErr == nil {
			t.Errorf("sent %v, health %+v", n.sent, e.Health())
		}
	})
}

func TestRoutedConfigValidation(t *testing.T) {
	good := routedConfig("198.18.1.0/24", 22)
	if err := good.Validate(); err != nil {
		t.Errorf("a good config: %v", err)
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/16", "192.168.7.0/24", "100.64.0.0/10", "198.18.0.0/16"} {
		c := routedConfig(p)
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for want, change := range map[string]func(*Config){
		"203.0.113.0/24 isn't private":     func(c *Config) { c.Ranges[0].Prefix = cidr("203.0.113.0/24") },
		"172.0.0.0/8 isn't private":        func(c *Config) { c.Ranges[0].Prefix = cidr("172.0.0.0/8") }, // only a part is
		"0.0.0.0/0 isn't private":          func(c *Config) { c.Ranges[0].Prefix = cidr("0.0.0.0/0") },
		"only IPv4 ranges can be":          func(c *Config) { c.Ranges[0].Prefix = cidr("2001:db8::/64") },
		"no IPv4 anchor":                   func(c *Config) { c.Ranges[0].Anchor = netip.Addr{} },
		"its anchor 203.0.113.1":           func(c *Config) { c.Ranges[0].Anchor = ip("203.0.113.1") },
		"0 isn't a TCP port":               func(c *Config) { c.Ranges[0].TCPPorts = []uint16{22, 0} },
		"rate for routed ranges":           func(c *Config) { c.RoutedRate = -1 },
		"connection tracking table is 1.5": func(c *Config) { c.ConntrackShare = 1.5 },
		"owned address space: ":            func(c *Config) { c.OwnedSpace = append(c.OwnedSpace, netip.Prefix{}) },
		`and another range in "as1"`: func(c *Config) {
			other := c.Ranges[0]
			other.ID, other.AddressSpaceID = "r2", "as2"
			c.Ranges = append(c.Ranges, other)
		},
	} {
		c := routedConfig("198.18.1.0/24", 22)
		change(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want an error with %q", err, want)
		}
	}
}

func TestAMethodNeedsItsKindOfRange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		if _, err := newTestEngine(t, &wire{}, routedConfig("198.18.1.0/28")).Run(t.Context(), sweepJob); !errors.Is(err, ErrNotInConfig) {
			t.Errorf("an ARP sweep of a routed range: %v", err)
		}
		if _, err := newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/28")).Run(t.Context(), ipSweepJob); !errors.Is(err, ErrNotInConfig) {
			t.Errorf("an IP sweep of an attached range: %v", err)
		}
	})
}

// Whatever answers, whatever is excluded, and whenever it's stopped: nothing goes to an
// excluded address, all sweeps together stay under the rate and their share of the
// connection tracking table, and a complete sweep finds exactly what's there.
func TestPropertyIPSweep(t *testing.T) {
	for seed := range seeds(t, 150) {
		rnd := randomFor(seed)
		synctest.Test(t, func(t *testing.T) {
			n := newRoutedNet(nil)
			n.table.max = 200 + rnd.IntN(5000)
			n.table.now = rnd.IntN(150)
			cfg := routedConfig(netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, 1, byte(rnd.IntN(256))}), 24+rnd.IntN(9)).Masked().String(), 22, 443)
			cfg.RoutedRate = 1 + rnd.IntN(400)
			cfg.ConntrackShare = 0.05 + rnd.Float64()*0.9
			if rnd.IntN(2) == 0 {
				cfg.Ranges[0].Rate = 1 + rnd.IntN(400)
			}
			for range rnd.IntN(4) {
				cfg.Exclude = append(cfg.Exclude, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, 1, byte(rnd.IntN(256))}), 26+rnd.IntN(7)))
			}
			other := cfg.Ranges[0]
			other.ID, other.Prefix = "r2", cidr("198.18.1.0/27")
			cfg.Ranges = append(cfg.Ranges, other)
			excluded := func(a netip.Addr) bool {
				return slices.ContainsFunc(cfg.Exclude, func(p netip.Prefix) bool { return p.Masked().Contains(a) })
			}
			answers := []envelopev1.IpSweepAnswer{noAnswer, noAnswer, tcpConnected, tcpReset, portUnreachable}
			for range rnd.IntN(80) {
				n.hosts[netip.AddrFrom4([4]byte{198, 18, 1, byte(rnd.IntN(256))})] = &farHost{
					echo: rnd.IntN(2) == 0, echoDelay: time.Duration(rnd.IntN(3000)) * time.Millisecond, deaf: rnd.IntN(3),
					ports: map[uint16]envelopev1.IpSweepAnswer{
						22: answers[rnd.IntN(len(answers))], 443: answers[rnd.IntN(len(answers))],
					},
					portDelay: time.Duration(rnd.IntN(1700)) * time.Millisecond,
				}
			}
			want := map[string]bool{} // whether an address has to answer
			for a := range hosts(cfg.Ranges[0].Prefix) {
				h := n.hosts[a]
				if h == nil || excluded(a) {
					continue
				}
				overTCP := h.ports[22] != noAnswer || h.ports[443] != noAnswer
				if overTCP || h.echo && h.deaf < 2 {
					want[a.String()] = true
				}
			}
			e := routedEngine(t, n, cfg)
			// The other sweep is of some of the same addresses, so it needs a prober of its own.
			second := newRoutedNet(nil)
			for a, h := range n.hosts {
				second.hosts[a] = new(*h)
			}
			calls := 0
			e.openProber = func(Clock) (prober, error) {
				if calls++; calls == 1 {
					return n, nil
				}
				return second, nil
			}
			e.entries.read = func() (conntrackTable, error) {
				table, _ := n.conntrack()
				second.mu.Lock()
				defer second.mu.Unlock()
				table.now += second.live()
				return table, nil
			}
			stopped := rnd.IntN(3) == 0
			if stopped {
				time.AfterFunc(time.Duration(rnd.IntN(20000))*time.Millisecond, func() {
					at := time.Now()
					e.Stop()
					if took := time.Since(at); took > 0 {
						t.Errorf("seed %d: stopping took %v", seed, took)
					}
				})
			}
			var both sync.WaitGroup
			var s *envelopev1.SnapshotChunk
			both.Go(func() {
				if res, err := e.Run(t.Context(), ipSweepJob); err == nil {
					s = res.Snapshot
				}
			})
			synctest.Wait()
			both.Go(func() { _, _ = e.Run(t.Context(), Job{Method: ipSweepJob.Method, Range: "r2"}) })
			both.Wait()

			for _, p := range append(slices.Clone(n.sent), second.sent...) {
				if excluded(p.to) {
					t.Errorf("seed %d: a probe went to %v, which is excluded", seed, p.to)
				}
			}
			packets := append(n.packets(), second.packets()...)
			slices.SortFunc(packets, time.Time.Compare)
			if err := checkRate(packets, cfg.RoutedRate, 3*limiterBurst(cfg.RoutedRate), 0); err != nil {
				t.Errorf("seed %d: a rate of %d: %v", seed, cfg.RoutedRate, err)
			}
			allowed := int(cfg.ConntrackShare * float64(n.table.max-n.table.now))
			if n.most > allowed {
				t.Errorf("seed %d: %d entries in the table, and %d are allowed", seed, n.most, allowed)
			}
			if s == nil || !s.Header.Complete {
				if !stopped {
					t.Errorf("seed %d: incomplete, though nothing stopped it: %v", seed, s.GetHeader().GetErrors())
				}
				return
			}
			for _, r := range s.GetIpSweep().Rows {
				a, _ := netip.AddrFromSlice(r.Ip)
				if h := n.hosts[a]; h == nil || !h.echo && !want[a.String()] {
					t.Errorf("seed %d: %v answered, and it's silent", seed, a)
				}
				delete(want, a.String())
			}
			if len(want) > 0 {
				t.Errorf("seed %d: these didn't answer: %v", seed, want)
			}
		})
		if t.Failed() {
			return
		}
	}
}

func TestStoppingAnIPSweepTakesNoTime(t *testing.T) {
	for _, after := range []time.Duration{time.Nanosecond, 500 * time.Millisecond, 1500 * time.Millisecond, 2500 * time.Millisecond, 5 * time.Second, 12 * time.Second} {
		for name, max := range map[string]int{"with room": 262144, "waiting for room": 100} {
			t.Run(fmt.Sprintf("%s after %v", name, after), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					n := newRoutedNet(nil)
					n.table.max = max
					e := routedEngine(t, n, routedConfig("198.18.0.0/16", 22, 443))
					var stoppedAt time.Time
					time.AfterFunc(after, func() {
						stoppedAt = time.Now()
						e.Stop()
						if took := time.Since(stoppedAt); took > 0 {
							t.Errorf("it took %v to stop", took)
						}
					})
					res, err := e.Run(t.Context(), ipSweepJob)
					if err != nil {
						t.Fatal(err)
					}
					wantIncomplete(t, res.Snapshot, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
					if at := n.packets(); len(at) > 0 && at[len(at)-1].After(stoppedAt) {
						t.Error("something was sent after it was stopped")
					}
				})
			})
		}
	}
}
