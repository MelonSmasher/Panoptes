package scan

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

const (
	tcp = enrichv1.Transport_TRANSPORT_TCP
	udp = enrichv1.Transport_TRANSPORT_UDP
)

var errLocal = errors.New("too many open files")

// network is a made-up one. A port that it doesn't list is closed on hosts that are up.
type network struct {
	hosts map[netip.Addr]*host
	delay time.Duration
	// outdated: it isn't known at the start what's excluded. Connecting would wait for that.
	outdated bool
	// excludes is excluded from when excluded says so.
	excludes netip.Addr
	excluded atomic.Bool
	// dials counts the attempts, and busy the connections that are open.
	dials, busy, most atomic.Int32
	// signs counts those that were only for a sign of life, and aren't in dials.
	signs atomic.Int32
	// trying are the ports that are being tried.
	trying level
}

// level is a count that remembers how high it was.
type level struct {
	mu        sync.Mutex
	now, most int
}

func (l *level) add(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now += n
	l.most = max(l.most, l.now)
}

// notes says how a port was asked in the usual way, or only listened to.
func (h *host) notes(port uint16, how string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.got = append(h.got, fmt.Sprintf("%d %s", port, how))
}

func (h *host) further(port uint16, questions []enrichv1.Question) (out contract.More) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, q := range questions {
		h.got = append(h.got, fmt.Sprintf("%d %s", port, strings.ToLower(strings.TrimPrefix(q.String(), "QUESTION_"))))
		out.Settled = append(out.Settled, q)
		if s, ok := h.more[port][q]; ok { // nil is an answer that nobody knows
			return contract.More{Service: proto.CloneOf(s), By: q, Settled: questions}
		}
	}
	return out
}

func (l *level) high() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.most
}

type host struct {
	refused dial.Why
	noRoute bool
	tooFar  bool
	// refusedLater is what comes out while a route is looked for.
	refusedLater dial.Why
	down         bool
	// instead is what every port does at some times, whatever it does otherwise.
	instead  func() (err error, does bool)
	ports    map[uint16]error // nil: it's open
	udp      map[uint16]error
	identify func(port uint16) *enrichv1.Service
	// more is what it answers to a question on a port, and got how each port was asked.
	more map[uint16]map[enrichv1.Question]*enrichv1.Service
	// named is what it answers to whoever asks by a name, on any port.
	named map[string]*enrichv1.Service
	// sites are what it has for a name. A nil one can't be reached.
	sites map[string]*enrichv1.Site
	// nobody is what it has for a name that nobody has, one time after the other. The last one stays.
	nobody []*enrichv1.Site
	// pages tell the pages of names apart. Without one, it's the same as that of a name that nobody has.
	pages map[string]string
	mu    sync.Mutex
	got   []string
	// faked are the ports answered by instead (not a sign of life).
	faked map[uint16]bool
	// tired is a host where each port answers once, and then no more, except for a sign of life.
	tired bool
	// wakesUp is one where each port is silent at first, and only then answers.
	wakesUp bool
	asked   sync.Map
}

func (n *network) Check(ip netip.Addr) error {
	if n.outdated && n.dials.Load() == 0 {
		return dial.ErrOutdated
	}
	if ip == n.excludes && n.excluded.Load() {
		return &dial.RefusedError{Addr: ip, Why: dial.NotATarget}
	}
	if h := n.hosts[ip]; h == nil || h.refused != "" {
		why := dial.NotATarget
		if h != nil {
			why = h.refused
		}
		return &dial.RefusedError{Addr: ip, Why: why}
	}
	return nil
}

func (n *network) Route(_ context.Context, ip netip.Addr) error {
	h := n.hosts[ip]
	if h.noRoute {
		return dial.ErrNoRoute
	}
	if h.tooFar {
		return dial.ErrTooFar
	}
	if h.refusedLater != "" {
		return &dial.RefusedError{Addr: ip, Why: h.refusedLater}
	}
	return nil
}

func (h *host) port(t enrichv1.Transport, port uint16, sign bool) error {
	ports := h.ports
	if t == udp {
		ports = h.udp
	}
	if h.down {
		return dial.ErrSilent
	}
	if h.instead != nil {
		if err, does := h.instead(); does {
			if !sign {
				h.mu.Lock()
				if h.faked == nil {
					h.faked = map[uint16]bool{}
				}
				h.faked[port] = true
				h.mu.Unlock()
			}
			return err
		}
	}
	if err, ok := ports[port]; ok {
		if _, again := h.asked.LoadOrStore(place{t, port}, true); !sign && (again && h.tired || !again && h.wakesUp) {
			return dial.ErrSilent
		}
		return err
	}
	return dial.ErrClosed
}

func (n *network) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	sign := ctx.Value(signOfLife{}) != nil
	if sign {
		n.signs.Add(1)
	} else {
		n.dials.Add(1)
	}
	n.trying.add(1)
	defer n.trying.add(-1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(n.delay):
	}
	if err := n.Check(to.Addr()); err != nil {
		return nil, err
	}
	if err := n.hosts[to.Addr()].port(tcp, to.Port(), sign); err != nil {
		return nil, err
	}
	a, b := net.Pipe()
	_ = b.Close()
	for now := n.busy.Add(1); ; {
		most := n.most.Load()
		if now <= most || n.most.CompareAndSwap(most, now) {
			break
		}
	}
	return &counted{Conn: a, n: n}, nil
}

type counted struct {
	net.Conn
	n    *network
	once sync.Once
}

func (c *counted) Close() error {
	c.once.Do(func() { c.n.busy.Add(-1) })
	return c.Conn.Close()
}

// The network is its own prober.
type prober struct{ *network }

func (p prober) TCP(_ context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service {
	p.hosts[to.Addr()].notes(to.Port(), "usual")
	defer func() { _ = conn.Close() }()
	return p.hosts[to.Addr()].identify(to.Port())
}

func (p prober) Listen(_ context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service {
	p.hosts[to.Addr()].notes(to.Port(), "listen")
	_ = conn.Close()
	return &enrichv1.Service{}
}

// Usual is so for Redis on its own port, and nowhere else.
func (p prober) Usual(port uint16, question enrichv1.Question) bool {
	return port == 637 && question == enrichv1.Question_QUESTION_REDIS
}

// More answers what the host has for further questions.
func (p prober) More(_ context.Context, to netip.AddrPort, questions []enrichv1.Question) contract.More {
	return p.hosts[to.Addr()].further(to.Port(), questions)
}

// Named has nothing for a name that the host doesn't know. A nil one is a port that can't be reached just then.
func (p prober) Named(_ context.Context, to netip.AddrPort, name string, secure bool) (*enrichv1.Service, error) {
	h := p.hosts[to.Addr()]
	h.notes(to.Port(), fmt.Sprintf("as %s %t", name, secure))
	s, ok := h.named[name]
	if ok && s == nil {
		return nil, errLocal
	}
	return proto.CloneOf(s), nil
}

// Site has nothing for a name that the host doesn't know.
func (p prober) Site(_ context.Context, to netip.AddrPort, name string, secure bool) (*enrichv1.Site, string, error) {
	h := p.hosts[to.Addr()]
	s, ok := h.sites[name]
	if !ok && len(name) > 50 { // it's made up
		h.notes(to.Port(), "nobody")
		if len(h.nobody) > 0 {
			if s = h.nobody[0]; s == nil {
				ok = true // it can't be reached
			}
			h.nobody = h.nobody[min(1, len(h.nobody)-1):]
		}
	} else {
		h.notes(to.Port(), fmt.Sprintf("site %s %t", name, secure))
	}
	if ok && s == nil {
		return nil, "", errLocal
	}
	if s = proto.CloneOf(s); s == nil {
		s = &enrichv1.Site{}
	}
	s.LeadsTo, s.Title = strings.ReplaceAll(s.LeadsTo, "\x00", name), strings.ReplaceAll(s.Title, "\x00", name)
	s.Port, s.Name, s.Secure, s.ObservedAt = uint32(to.Port()), name, secure, timestamppb.Now()
	return s, h.pages[name], nil
}

func (p prober) UDP(_ context.Context, ip netip.Addr, probe enrichv1.UdpProbe) (*enrichv1.Service, error) {
	port := contract.UDPPort(probe)
	if err := p.hosts[ip].port(udp, port, false); err != nil {
		return nil, err
	}
	return p.hosts[ip].identify(port), nil
}

func plain(uint16) *enrichv1.Service {
	return &enrichv1.Service{Protocol: "ssh", Data: "SSH-2.0-Example"}
}

var (
	one   = netip.MustParseAddr("192.0.2.10")
	two   = netip.MustParseAddr("2001:db8::10")
	three = netip.MustParseAddr("192.0.2.11")
)

func job(last uint32, targets ...netip.Addr) *enrichv1.Job {
	j := &enrichv1.Job{
		JobId: "j1", OrgId: "acme", AddressSpaceId: "hq", DeviceId: "d1", IssuedAt: timestamppb.Now(), StartBefore: timestamppb.Now(),
		Profile: &enrichv1.Profile{
			TcpPorts: []*enrichv1.PortRange{{First: 1, Last: last}}, UdpProbes: contract.UDPProbes(), Identify: true,
			Rate: 1000, Concurrency: 20, ConnectTimeout: durationpb.New(time.Second), TimeLimit: durationpb.New(time.Minute),
		},
	}
	for i, ip := range targets {
		j.Targets = append(j.Targets, &enrichv1.Target{Ip: ip.AsSlice(), Generation: int64(i + 1)})
	}
	return j
}

// run does a job and checks what every job's results have to be like.
func run(t *testing.T, ctx context.Context, j *enrichv1.Job, n *network) (results []*enrichv1.Result, logs string) {
	t.Helper()
	if err := contract.CheckJob(j); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	err := Run(ctx, j, n, prober{n}, nil, nil, nil, slog.New(slog.NewTextHandler(&log, nil)), func(r *enrichv1.Result) error {
		results = append(results, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n.busy.Load() != 0 {
		t.Errorf("%d connections are still open", n.busy.Load())
	}
	for i, r := range results {
		if r.GetRunId() == "" || r.GetRunId() != results[0].GetRunId() {
			t.Errorf("result %d is of the run %q, and the first one of %q", i, r.GetRunId(), results[0].GetRunId())
		}
		if r.GetPart() != uint32(i) || (r.GetOutcome() != 0) != (i == len(results)-1) {
			t.Errorf("result %d is part %d, with the outcome %v", i, r.GetPart(), r.GetOutcome())
		}
		w := contract.Worker{OrgID: "acme", AddressSpaceID: "hq", WorkerID: "w1"}
		_, data, err := w.Wrap(r)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := contract.OpenResult(w.ResultSubject(), data)
		if err != nil {
			t.Fatal(err)
		}
		if err := contract.CheckAnswers(j, opened.Result); err != nil {
			t.Error(err)
		}
	}
	return results, log.String()
}

// summary is what the results say about one address, put together again.
type summary struct {
	responded, refused bool
	attempted, closed  map[enrichv1.Transport][]uint16
	open               map[enrichv1.Transport]map[uint16]*enrichv1.Service
}

func summarize(t *testing.T, results []*enrichv1.Result, ip netip.Addr) summary {
	t.Helper()
	s := summary{
		attempted: map[enrichv1.Transport][]uint16{}, closed: map[enrichv1.Transport][]uint16{},
		open: map[enrichv1.Transport]map[uint16]*enrichv1.Service{tcp: {}, udp: {}},
	}
	for _, r := range results {
		for _, target := range r.GetTargets() {
			if !bytes.Equal(target.GetIp(), ip.AsSlice()) {
				continue
			}
			s.responded, s.refused = target.GetResponded(), target.GetRefusal() != 0
			for transport, a := range map[enrichv1.Transport]*enrichv1.Attempts{tcp: target.GetTcp(), udp: target.GetUdp()} {
				for dst, src := range map[*[]*enrichv1.PortRange]map[enrichv1.Transport][]uint16{&a.Attempted: s.attempted, &a.Closed: s.closed} {
					set, err := contract.PortsIn(*dst)
					if err != nil {
						t.Fatal(err)
					}
					src[transport] = append(src[transport], set.List()...)
				}
			}
			for _, service := range target.GetServices() {
				s.open[service.GetTransport()][uint16(service.GetPort())] = service
			}
		}
	}
	for _, m := range []map[enrichv1.Transport][]uint16{s.attempted, s.closed} {
		for transport := range m {
			slices.Sort(m[transport])
			if len(slices.Compact(slices.Clone(m[transport]))) != len(m[transport]) {
				t.Error("a port is in more than one part")
			}
		}
	}
	return s
}

func TestAJob(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{
		one: {
			ports:    map[uint16]error{22: nil, 80: nil, 25: dial.ErrSilent, 30: errLocal},
			udp:      map[uint16]error{53: nil, 161: dial.ErrSilent, 123: errLocal},
			identify: plain,
		},
		two: {down: true},
	}}
	j := job(100, one, two)
	results, _ := run(t, t.Context(), j, n)
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
		t.Errorf("two ports couldn't be tried, and the outcome is %v", got)
	}
	s := summarize(t, results, one)
	if !s.responded || len(s.attempted[tcp]) != 99 || slices.Contains(s.attempted[tcp], 30) {
		t.Errorf("it attempted %v", s.attempted[tcp])
	}
	if len(s.closed[tcp]) != 96 || slices.Contains(s.closed[tcp], 25) || slices.Contains(s.closed[tcp], 22) {
		t.Errorf("closed: %v", s.closed[tcp])
	}
	if !slices.Equal(s.attempted[udp], []uint16{53, 137, 161, 1900, 5353}) || !slices.Equal(s.closed[udp], []uint16{137, 1900, 5353}) {
		t.Errorf("UDP: attempted %v, closed %v", s.attempted[udp], s.closed[udp])
	}
	if len(s.open[tcp]) != 2 || s.open[tcp][22].GetProtocol() != "ssh" || len(s.open[udp]) != 1 {
		t.Errorf("open: %v", s.open)
	}
	if n.most.Load() > 20 {
		t.Errorf("%d connections at a time", n.most.Load())
	}
	if s := summarize(t, results, two); s.responded || len(s.attempted[tcp]) != 100 || len(s.closed[tcp])+len(s.open[tcp]) != 0 {
		t.Errorf("a host that's down: %+v", s)
	}

	n.hosts[one].ports[30], n.hosts[one].udp[123] = nil, nil
	results, _ = run(t, t.Context(), j, n)
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("every port was tried, and the outcome is %v", got)
	}
}

// What's open among the ports that come first is known long before the rest, on every target, and even if one of them
// takes its time to say what it is. The last result about each target has everything, once.
func TestSomePortsFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		slow := func(port uint16) *enrichv1.Service {
			if port == 443 {
				time.Sleep(40 * time.Second)
			}
			return plain(port)
		}
		up := func() *host {
			return &host{ports: map[uint16]error{22: nil, 443: nil, 900: nil, 80: dial.ErrSilent}, identify: slow}
		}
		n := &network{delay: 100 * time.Millisecond, hosts: map[netip.Addr]*host{one: up(), two: {down: true}, three: up()}}
		for i := range 4 {
			n.hosts[netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)})] = &host{down: true}
		}
		j := job(1000, two)
		for ip := range n.hosts {
			if ip != two {
				j.Targets = append(j.Targets, &enrichv1.Target{Ip: ip.AsSlice(), Generation: 1})
			}
		}
		j.Profile.FirstTcpPorts = contract.Ports(22, 25, 80, 443).Ranges()
		start := time.Now()
		var first, rest []*enrichv1.Result
		var at []time.Duration
		err := Run(t.Context(), j, n, prober{n}, nil, nil, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
			if r = proto.CloneOf(r); len(at) < 2 {
				first = append(first, r)
			} else {
				rest = append(rest, r)
			}
			if int(r.GetPart()) != len(at) {
				t.Errorf("part %d comes as number %d", r.GetPart(), len(at))
			}
			at = append(at, time.Since(start))
			if err := contract.CheckResult(r); err != nil {
				t.Error(err)
			}
			return contract.CheckAnswers(j, r)
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(at) != 2+7+1 || at[1] > 7*time.Second || at[2] < at[1]+10*time.Second {
			t.Fatalf("results came after %v, want two within seconds, and then one for each target, and the end", at)
		}
		for _, ip := range []netip.Addr{one, three} {
			early := summarize(t, first, ip)
			if !early.responded || !slices.Equal(early.attempted[tcp], []uint16{22}) || len(early.closed[tcp]) != 0 || early.open[tcp][22].GetProtocol() != "ssh" {
				t.Errorf("%s: at first it says %+v, want just port 22", ip, early)
			}
			late := summarize(t, rest, ip)
			if len(late.attempted[tcp]) != 1000 || len(late.closed[tcp]) != 996 || len(late.open[tcp]) != 3 {
				t.Errorf("%s: in the end, %d are attempted, %d closed and %d open", ip, len(late.attempted[tcp]), len(late.closed[tcp]), len(late.open[tcp]))
			}
		}
		if got := rest[len(rest)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
			t.Errorf("the outcome is %v", got)
		}
	})
}

// A host that can't cope with a scan, or something that shuts the worker out, ends it. What was found by then counts, and
// nothing that came after the last sign of life. A host that's only busy for a moment is waited for.
func TestAHostThatStopsAnswering(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		open     []uint16
		then     error         // what every port does after 600 connections
		back     time.Duration // when it's as before
		stopped  bool
		most     int32 // connections
		closed   int   // ports that are said to be closed, at most
		complete bool
	}{
		// With 20 connections at a time, up to 19 already in flight can finish before each of the first two signs of life
		// snapshots them (still well before dial 600, when the host hangs; h.faked checks that none came after).
		"it hangs":                            {open: []uint16{80, 443}, then: dial.ErrSilent, stopped: true, most: 850, closed: 540},
		"it hangs, and nothing was open":      {then: dial.ErrSilent, stopped: true, most: 850, closed: 542},
		"something refuses in its name":       {open: []uint16{80, 443}, then: dial.ErrClosed, stopped: true, most: 850, closed: 540},
		"something refuses, nothing was open": {then: dial.ErrClosed, most: 3100, closed: 3000, complete: true},
		"it's busy for a moment":              {open: []uint16{80, 443}, then: dial.ErrSilent, back: 5 * time.Second, most: 3100, closed: 2998, complete: true},
		"it takes a minute":                   {open: []uint16{80, 443}, then: dial.ErrSilent, back: 40 * time.Second, most: 3100, closed: 2998, complete: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := &host{ports: map[uint16]error{}, identify: func(uint16) *enrichv1.Service { return &enrichv1.Service{Protocol: "http"} }}
				for _, p := range c.open {
					h.ports[p] = nil
				}
				n := &network{delay: 10 * time.Millisecond, hosts: map[netip.Addr]*host{one: h}}
				var mu sync.Mutex
				var since time.Time
				h.instead = func() (error, bool) {
					mu.Lock()
					defer mu.Unlock()
					if n.dials.Load() < 600 || !since.IsZero() && c.back > 0 && time.Since(since) > c.back {
						return nil, false
					}
					if since.IsZero() {
						since = time.Now()
					}
					return c.then, true
				}
				j := job(3000, one)
				j.Profile.TimeLimit, j.Profile.UdpProbes = durationpb.New(10*time.Minute), nil
				j.Profile.FirstTcpPorts = contract.Ports(80, 443).Ranges()
				results, _ := run(t, t.Context(), j, n)
				var last *enrichv1.TargetResult
				for _, r := range results {
					for _, target := range r.GetTargets() {
						last = target
					}
				}
				if last.GetStoppedAnswering() != c.stopped {
					t.Errorf("it stopped answering: %v", last.GetStoppedAnswering())
				}
				if got := results[len(results)-1].GetOutcome() == enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE; got != c.complete {
					t.Errorf("the outcome is %v", results[len(results)-1].GetOutcome())
				}
				if got := n.dials.Load(); got > c.most || n.signs.Load() == 0 {
					t.Errorf("%d connections, want %d at most", got, c.most)
				}
				closed, err := contract.PortsIn(last.GetTcp().GetClosed())
				if err != nil {
					t.Fatal(err)
				}
				if got := len(closed.List()); got > c.closed || c.complete && c.back == 0 && got != c.closed || got < 200 {
					t.Errorf("%d ports are closed, want up to %d", got, c.closed)
				}
				if c.stopped {
					for _, p := range closed.List() {
						if h.faked[p] {
							t.Errorf("port %d is said to be closed, though the host had stopped answering", p)
						}
					}
				}
				if len(last.GetServices()) != len(c.open) {
					t.Errorf("%d services, want %d", len(last.GetServices()), len(c.open))
				}
			})
		})
	}
}

// While one of a device's addresses is waited for, the others go on. And if somebody stops the scan in the middle of that,
// nothing counts that came after the last sign of life, although nobody knows whether the host has hung.
func TestWaitingForOneAddress(t *testing.T) {
	t.Parallel()
	for name, cancelled := range map[string]bool{"to its end": false, "somebody cancels it": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := &host{ports: map[uint16]error{80: nil}, identify: plain}
				n := &network{delay: 10 * time.Millisecond, hosts: map[netip.Addr]*host{one: h, three: {ports: map[uint16]error{80: nil}, identify: plain}}}
				start := time.Now()
				h.instead = func() (error, bool) { return dial.ErrClosed, time.Since(start) > 200*time.Millisecond } // something refuses in its name
				j := job(1000, one, three)
				j.Profile.UdpProbes, j.Profile.FirstTcpPorts, j.Profile.TimeLimit = nil, contract.Ports(80).Ranges(), durationpb.New(10*time.Minute)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if cancelled {
					time.AfterFunc(30*time.Second, func() { cancel(ErrCancelled) })
				}
				took := map[netip.Addr]time.Duration{}
				last := map[netip.Addr]*enrichv1.TargetResult{}
				pictures := make(chan netip.Addr, 6)
				if err := Run(ctx, j, n, prober{n}, nil, nil, recordingCamera{pictures}, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
					for _, target := range r.GetTargets() {
						ip, _ := contract.Addr(target.GetIp())
						took[ip], last[ip] = time.Since(start), target
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				close(pictures)
				var calls int
				for ip := range pictures {
					if ip != three {
						t.Errorf("picture request for the host that stopped answering: %v", ip)
					}
					calls++
				}
				if calls != 3 {
					t.Errorf("got %d picture calls, want web, VNC and camera for the responsive host", calls)
				}
				if took[three] > 2*time.Second || took[one] < 29*time.Second {
					t.Errorf("the one that answers took %v, and the other %v", took[three], took[one])
				}
				closed, err := contract.PortsIn(last[one].GetTcp().GetClosed())
				if err != nil {
					t.Fatal(err)
				}
				if got := len(closed.List()); got > 250 || last[one].GetStoppedAnswering() == cancelled || len(last[one].GetServices()) != 1 {
					t.Errorf("%d of its ports are closed, it has stopped answering: %v, and it has %d services", got, last[one].GetStoppedAnswering(), len(last[one].GetServices()))
				}
			})
		})
	}
}

type recordingCamera struct{ calls chan<- netip.Addr }

func (r recordingCamera) Take(_ context.Context, ip netip.Addr, _ []*enrichv1.Service) {
	r.calls <- ip
}

func (r recordingCamera) Watch(_ context.Context, ip netip.Addr, _ []*enrichv1.Service) []*enrichv1.CameraLook {
	r.calls <- ip
	return nil
}

func (r recordingCamera) Look(_ context.Context, ip netip.Addr, _ []*enrichv1.Service) []*enrichv1.ScreenLook {
	r.calls <- ip
	return nil
}

func (recordingCamera) Begun() *enrichv1.Looks { return nil }

// Port 53 is a router's, as the job knows. That it answers says nothing about the host.
func TestSomebodyElsesPortIsNoSign(t *testing.T) {
	t.Parallel()
	s := &scanner{on: &enrichv1.Target{InPlace: []*enrichv1.InPlace{{WorkerId: "w1", Transport: tcp, Port: 53, Answers: [][]byte{{1}}}}}}
	s.services = []*enrichv1.Service{{Port: 53, Transport: tcp, Protocol: "dns"}, {Port: 22, Transport: tcp, Protocol: "ssh"}}
	if g := s.signs(); !slices.Equal(g.open, []uint16{22}) {
		t.Errorf("it goes by %v, want port 22 alone", g.open)
	}
	s.on.OwnTcp = contract.Ports(53).Ranges()
	if g := s.signs(); !slices.Equal(g.open, []uint16{53}) { // SSH is left alone then
		t.Errorf("the port is the host's own, and it goes by %v", g.open)
	}
}

func TestTargetsThatAreRefused(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {refused: dial.Excluded}, two: {refused: dial.Forbidden}, three: {refused: dial.Guarded}}}
	results, logs := run(t, t.Context(), job(10, one, two, three), n)
	want := map[string]enrichv1.TargetRefusal{
		string(one.AsSlice()): enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED, string(two.AsSlice()): enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN,
		string(three.AsSlice()): enrichv1.TargetRefusal_TARGET_REFUSAL_GUARDED,
	}
	for _, r := range results[:3] {
		if got := r.GetTargets()[0]; got.GetRefusal() != want[string(got.GetIp())] {
			t.Errorf("got %v", got)
		}
	}
	if n.dials.Load() != 0 {
		t.Error("it connected all the same")
	}
	// Nothing was looked at, so that's no complete scan. With another target that was, it is.
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
		t.Errorf("the outcome is %v", got)
	}
	n = &network{hosts: map[netip.Addr]*host{one: {refused: dial.Excluded}, two: {}}}
	results, _ = run(t, t.Context(), job(10, one, two), n)
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("with one that isn't refused, the outcome is %v", got)
	}
	if !strings.Contains(logs, "can't be connected to") {
		t.Errorf("the log says %q", logs)
	}
}

// Not knowing what's excluded is no refusal: the target gets its scan once that's known.
func TestATargetThatNobodyKnowsAbout(t *testing.T) {
	t.Parallel()
	n := &network{outdated: true, hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{22: nil}, identify: plain}}}
	j := job(30, one)
	j.Profile.UdpProbes = nil
	results, _ := run(t, t.Context(), j, n)
	if s := summarize(t, results, one); s.refused || len(s.attempted[tcp]) != 30 || s.open[tcp][22] == nil {
		t.Errorf("got %+v", s)
	}
}

func TestWithoutIdentifying(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{22: nil}, identify: func(uint16) *enrichv1.Service { panic("it was asked") }}}}
	j := job(30, one)
	j.Profile.Identify, j.Profile.UdpProbes = false, nil
	results, logs := run(t, t.Context(), j, n)
	s := summarize(t, results, one)
	if s.open[tcp][22] == nil || s.open[tcp][22].GetProtocol() != "" || logs != "" {
		t.Errorf("got %v, and the log says %q", s.open, logs)
	}
}

func TestAProbeThatCrashesCostsNothingElse(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {
		ports: map[uint16]error{22: nil, 80: nil},
		udp:   map[uint16]error{53: nil, 137: nil},
		identify: func(port uint16) *enrichv1.Service {
			if port == 80 || port == 53 {
				panic("index out of range")
			}
			return plain(port)
		},
	}}}
	results, logs := run(t, t.Context(), job(100, one), n)
	s := summarize(t, results, one)
	if s.open[tcp][80] == nil || s.open[tcp][22].GetProtocol() != "ssh" || s.open[udp][137] == nil {
		t.Errorf("open: %v", s.open)
	}
	if slices.Contains(s.attempted[udp], 53) {
		t.Error("the UDP probe that crashed counts as an attempt")
	}
	if strings.Count(logs, "a probe crashed") != 2 {
		t.Errorf("the log says %q", logs)
	}
}

// Questions over UDP count as well when it's about time for a sign of life.
func TestSignsOfLifeAfterQuestionsOverUDP(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{22: nil}, udp: map[uint16]error{}, identify: plain}}}
	j := job(pieceSize-1, one)
	j.Profile.Concurrency = 1 // so remaining tasks can't finish while the first check is taking its count
	if len(j.GetProfile().GetUdpProbes()) < 2 {
		t.Fatal("there are too few questions for one to come after a piece")
	}
	run(t, t.Context(), j, n)
	if got := n.signs.Load(); got != 2 {
		t.Errorf("%d signs of life, want one after a piece and one at the end", got)
	}
}

// The log says for each host whether it counts as behind a router, and why.
func TestWhereAHostIs(t *testing.T) {
	t.Parallel()
	h := func() *host { return &host{ports: map[uint16]error{22: nil}, identify: plain} }
	n := &network{hosts: map[netip.Addr]*host{one: h(), three: h()}}
	var log bytes.Buffer
	if err := Run(t.Context(), job(30, one, three), knows{n}, prober{n}, nil, nil, nil, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		func(*enrichv1.Result) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`target=192.0.2.10 near=true because="it's next door"`, `target=192.0.2.11 near=false because="nothing shows that no router is in between"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("%q isn't in the log:\n%s", want, log.String())
		}
	}
}

// knows is a network of which it's known that one host is near.
type knows struct{ *network }

func (knows) Near(ip netip.Addr) string {
	if ip == one {
		return "it's next door"
	}
	return ""
}

// These two go by a made-up clock, so it doesn't matter how busy the machine is.
func TestAJobThatIsCutShort(t *testing.T) {
	t.Parallel()
	// Twenty ports at a time take 10 ms, so all of them would take half a minute.
	// What came after the last sign of life doesn't count, and that was after 1,750.
	const after, tried = 1005 * time.Millisecond, 7 * pieceSize
	for _, how := range []string{"stopped", "cancelled", "out of time"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := &network{delay: 10 * time.Millisecond, hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{}, identify: plain}}}
				j := job(60000, one)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if how == "stopped" {
					time.AfterFunc(after, func() { cancel(nil) })
				} else if how == "cancelled" {
					time.AfterFunc(after, func() { cancel(ErrCancelled) })
				} else {
					j.Profile.TimeLimit = durationpb.New(after)
				}
				start := time.Now()
				results, _ := run(t, ctx, j, n)
				if took := time.Since(start); took != after {
					t.Errorf("it took %v", took)
				}
				s := summarize(t, results, one)
				if outcome := results[len(results)-1].GetOutcome(); outcome != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
					t.Errorf("the outcome is %v", outcome)
				}
				if back := results[len(results)-1].GetGivenBack(); back != (how == "stopped") {
					t.Errorf("it says that the job goes on elsewhere: %v", back)
				}
				// With 20 connections at a time, up to 19 other workers can already be past watch.goesOn when the 250th sets
				// the pause, finishing before look snapshots s.soFar (or overlapping with answers), so each piece can reach
				// pieceSize + 19 = 269, and 7 pieces can reach 7 × 269 = 1,883. The few questions over UDP count towards a
				// piece too, wherever they come in the order.
				if n, closed := len(s.attempted[tcp])+len(s.attempted[udp]), len(s.closed[tcp])+len(s.closed[udp]); n < tried || n > 7*(pieceSize+int(j.Profile.Concurrency)-1) || closed != n {
					t.Errorf("it says that it tried %d ports and %d are closed, not about %d", n, closed, tried)
				}
			})
		})
	}
}

// Every port has been tried by then, but it isn't known what's behind one of them.
func TestTimeRunsOutAtTheLastPort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		slow := func(uint16) *enrichv1.Service {
			time.Sleep(3 * time.Second)
			return &enrichv1.Service{}
		}
		n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{80: nil}, identify: slow}}}
		for limit, want := range map[time.Duration]enrichv1.JobOutcome{
			2 * time.Second: enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT,
			4 * time.Second: enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE,
		} {
			j := job(100, one)
			j.Profile.TimeLimit = durationpb.New(limit)
			results, _ := run(t, t.Context(), j, n)
			s := summarize(t, results, one)
			tried := 100
			if want == enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
				tried = 1 // nobody has asked the host again since the others were refused
			}
			if got := results[len(results)-1].GetOutcome(); got != want || s.open[tcp][80] == nil || len(s.attempted[tcp]) != tried ||
				s.open[tcp][80].GetUnfinished() != (want == enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT) {
				t.Errorf("within %v: %v, with %d ports tried, and open: %v", limit, got, len(s.attempted[tcp]), s.open[tcp])
			}
		}
	})
}

// A job is about one device, however many addresses that has. So its limits are for all of them
// together.
func TestTheTargetsShareTheConnections(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := &network{delay: 10 * time.Millisecond, hosts: map[netip.Addr]*host{}}
		j := job(300)
		for i := range byte(4) {
			ip := netip.AddrFrom4([4]byte{192, 0, 2, 10 + i})
			n.hosts[ip] = &host{identify: plain}
			j.Targets = append(j.Targets, &enrichv1.Target{Ip: ip.AsSlice(), Generation: 1})
		}
		start := time.Now()
		results, _ := run(t, t.Context(), j, n)
		if got := n.trying.high(); got != 20 {
			t.Errorf("it tried %d ports at once, want the job's 20", got)
		}
		// 1200 ports, twenty at a time, and two signs of life for each target.
		if took := time.Since(start); took < 600*time.Millisecond || took > 620*time.Millisecond {
			t.Errorf("it took %v", took)
		}
		if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
			t.Errorf("the outcome is %v", got)
		}
	})
}

// A device can have an address that the worker can't get to. The rest of the job is done all the
// same, and it's complete: there's no use in trying it again soon.
func TestAnAddressWithoutARoute(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{80: nil}, identify: plain}, two: {noRoute: true}}}
	results, _ := run(t, t.Context(), job(100, one, two), n)
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("the outcome is %v", got)
	}
	if s := summarize(t, results, one); len(s.attempted[tcp]) != 100 || s.open[tcp][80] == nil {
		t.Errorf("at the address with a route, it tried %d ports", len(s.attempted[tcp]))
	}
	for _, r := range results {
		for _, target := range r.GetTargets() {
			want := enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED
			if bytes.Equal(target.GetIp(), two.AsSlice()) {
				want = enrichv1.TargetRefusal_TARGET_REFUSAL_UNREACHABLE
			}
			if target.GetRefusal() != want {
				t.Errorf("%v: %v, want %v", target.GetIp(), target.GetRefusal(), want)
			}
		}
	}
	if n.dials.Load() != 100 {
		t.Errorf("it dialed %d times, want 100", n.dials.Load())
	}
}

// An exclusion can arrive while the scan of an address is about to start.
func TestExcludedWhileLookingForARoute(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {identify: plain}, two: {refusedLater: dial.Excluded}}}
	results, _ := run(t, t.Context(), job(100, one, two), n)
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("the outcome is %v", got)
	}
	if !slices.ContainsFunc(results, func(r *enrichv1.Result) bool {
		return slices.ContainsFunc(r.GetTargets(), func(t *enrichv1.TargetResult) bool {
			return bytes.Equal(t.GetIp(), two.AsSlice()) && t.GetRefusal() == enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED
		})
	}) {
		t.Errorf("nothing says that it's excluded: %v", results)
	}
	if n.dials.Load() != 100 {
		t.Errorf("it dialed %d times, want 100", n.dials.Load())
	}
}

// One service that can't be sent the way it is doesn't take the others with it.
func TestAServiceThatIsntFitToBeSent(t *testing.T) {
	t.Parallel()
	identify := func(port uint16) *enrichv1.Service {
		if port == 443 {
			return &enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "nas.example"}}} // without a fingerprint
		}
		return plain(port)
	}
	n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{22: nil, 443: nil}, identify: identify}}}
	results, logs := run(t, t.Context(), job(500, one), n)
	s := summarize(t, results, one)
	if s.open[tcp][22].GetProtocol() != "ssh" || s.open[tcp][443] == nil || s.open[tcp][443].GetProtocol() != "" || !strings.Contains(logs, "fingerprints") {
		t.Errorf("got %v, and the log says %s", s.open[tcp], logs)
	}
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("the outcome is %v", got)
	}
}

func TestAPortThatResetsEveryConnection(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{80: fmt.Errorf("%w: connection reset by peer", dial.ErrReset)}, identify: plain}}}
	results, _ := run(t, t.Context(), job(100, one), n)
	s := summarize(t, results, one)
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE || s.open[tcp][80] == nil || len(s.attempted[tcp]) != 100 {
		t.Errorf("%v, with %d ports tried, and open: %v", got, len(s.attempted[tcp]), s.open[tcp])
	}
}

// An exclusion cuts the connection of a probe. What the probe has heard by then isn't all there is.
func TestExcludedWhileAskingAPort(t *testing.T) {
	t.Parallel()
	h := &host{ports: map[uint16]error{80: nil}}
	h.identify = func(uint16) *enrichv1.Service {
		h.refused = dial.Excluded
		return &enrichv1.Service{Protocol: "ssl"}
	}
	n := &network{hosts: map[netip.Addr]*host{one: h}}
	j := job(1, one)
	j.Profile.TcpPorts, j.Profile.UdpProbes = []*enrichv1.PortRange{{First: 80, Last: 80}}, nil
	results, _ := run(t, t.Context(), j, n)
	if s := summarize(t, results, one).open[tcp][80]; !s.GetUnfinished() {
		t.Errorf("got %v", s)
	}
}

func TestAHostWithEverythingOpen(t *testing.T) {
	t.Parallel()
	open := map[uint16]error{}
	for p := range uint16(5000) {
		open[p] = nil
	}
	n := &network{hosts: map[netip.Addr]*host{one: {ports: open, identify: plain}}}
	results, _ := run(t, t.Context(), job(5000, one), n)
	s := summarize(t, results, one)
	if got := len(s.open[tcp]) + len(s.open[udp]); got < maxOpen || got > maxOpen+20 {
		t.Errorf("it looked at %d ports", got)
	}
	if results[len(results)-1].GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Error("the job says that there's more to do, which there will be every time")
	}
	if len(s.attempted[tcp]) > maxOpen+20 {
		t.Errorf("it says that it tried %d ports", len(s.attempted[tcp]))
	}
}

func TestWhenResultsCantBeSent(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {}, two: {}}}
	broken, calls := errors.New("no connection"), 0
	err := Run(t.Context(), job(10, one, two), n, prober{n}, nil, nil, nil, slog.New(slog.DiscardHandler), func(*enrichv1.Result) error {
		calls++
		return broken
	})
	if !errors.Is(err, broken) || calls != 1 {
		t.Errorf("%v after %d calls", err, calls)
	}
}

func TestRefuse(t *testing.T) {
	t.Parallel()
	r := Refuse(job(10, one))
	if err := contract.CheckResult(r); err != nil {
		t.Error(err)
	}
	if r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED || r.GetJobId() != "j1" || r.GetRunId() == "" || r.GetRunId() == Refuse(job(10, one)).GetRunId() {
		t.Errorf("got %v", r)
	}
}

// Whatever a network is like, the results add up to it, however many parts they come in. The
// environment can set the seed and the number of rounds.
func TestResultsAddUp(t *testing.T) {
	t.Parallel()
	number := func(name string, def uint64) uint64 {
		if n, err := strconv.ParseUint(os.Getenv(name), 10, 64); err == nil {
			return n
		}
		return def
	}
	seed, rounds := number("PANOPTES_TEST_SEED", 0), number("PANOPTES_TEST_ROUNDS", 30)
	for i := range rounds {
		rng := rand.New(rand.NewPCG(seed+i, 2))
		last := uint16(1 + rng.IntN(400))
		sizes := map[uint16]int{}
		h := &host{ports: map[uint16]error{}, udp: map[uint16]error{}, down: rng.IntN(10) == 0}
		h.identify = func(port uint16) *enrichv1.Service {
			return &enrichv1.Service{Protocol: "http", Data: strings.Repeat("x", sizes[port]), Http: &enrichv1.Http{Html: strings.Repeat("y", 4*sizes[port])}}
		}
		for port := range last {
			sizes[port+1] = rng.IntN(20 << 10)
			if rng.IntN(5) > 0 {
				h.ports[port+1] = []error{nil, dial.ErrClosed, dial.ErrSilent, errLocal}[rng.IntN(4)]
			}
		}
		for _, p := range contract.UDPProbes() {
			h.udp[contract.UDPPort(p)] = []error{nil, dial.ErrClosed, dial.ErrSilent, errLocal}[rng.IntN(4)]
		}
		n := &network{hosts: map[netip.Addr]*host{one: h}}
		results, _ := run(t, t.Context(), job(uint32(last), one), n)
		s := summarize(t, results, one)
		for transport, ports := range map[enrichv1.Transport][]uint16{tcp: nil, udp: {53, 123, 137, 161, 1900, 5353}} {
			if transport == tcp {
				for port := range last {
					ports = append(ports, port+1)
				}
			}
			for _, port := range ports {
				err := h.port(transport, port, false)
				attempted := slices.Contains(s.attempted[transport], port)
				closed, open := slices.Contains(s.closed[transport], port), s.open[transport][port] != nil
				if attempted == errors.Is(err, errLocal) || closed != errors.Is(err, dial.ErrClosed) || open != (err == nil) {
					t.Fatalf("seed %d: %v port %d is %v, and the results say attempted %v, closed %v, open %v", seed+i, transport, port, err, attempted, closed, open)
				}
				if want := h.identify(port); open && transport == tcp {
					contract.Tidy(want)
					if got := s.open[transport][port]; got.GetData() != want.GetData() || !proto.Equal(got.GetHttp(), want.GetHttp()) {
						t.Fatalf("seed %d: port %d has another service", seed+i, port)
					}
				}
			}
		}
	}
}

type camera func(ctx context.Context, ip netip.Addr, services []*enrichv1.Service)

func (camera) Begun() *enrichv1.Looks { return nil }

func (camera) Watch(context.Context, netip.Addr, []*enrichv1.Service) []*enrichv1.CameraLook {
	return nil
}

func (camera) Look(context.Context, netip.Addr, []*enrichv1.Service) []*enrichv1.ScreenLook {
	return nil
}

func (f camera) Take(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) {
	f(ctx, ip, services)
}

type asker func(context.Context, netip.Addr, []*enrichv1.Service)

func (a asker) See([]*enrichv1.Service) bool { return true }

func (a asker) Ask(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) {
	a(ctx, ip, services)
}

// So are further questions. What they add is brought into order like everything else.
func TestFurtherQuestions(t *testing.T) {
	t.Parallel()
	for what, ask := range map[string]asker{
		"an answer": func(_ context.Context, _ netip.Addr, services []*enrichv1.Service) {
			services[0].Asked = []*enrichv1.Asked{{Rule: "lamp", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED}}
			services[0].About = []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, Rule: "lamp", Revision: 1, Name: "Lamp", Model: "L1", ObservedAt: timestamppb.Now()}}
		},
		"an answer that can't be sent": func(_ context.Context, _ netip.Addr, services []*enrichv1.Service) {
			services[0].About = []*enrichv1.About{{Rule: "lamp"}}
		},
		"a crash":          func(context.Context, netip.Addr, []*enrichv1.Service) { panic("question") },
		"no time for that": func(ctx context.Context, _ netip.Addr, _ []*enrichv1.Service) { <-ctx.Done() },
	} {
		n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{8: nil}, identify: plain}}}
		j := job(10, one)
		j.Profile.TimeLimit = durationpb.New(2 * time.Second)
		var got []*enrichv1.Result
		if err := Run(t.Context(), j, n, prober{n}, nil, ask, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
			got = append(got, r)
			return contract.CheckResult(r)
		}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if len(got) != 2 || got[1].GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE || len(got[0].GetTargets()[0].GetServices()) != 1 {
			t.Fatalf("%s: the results are %v", what, got)
		}
		s := got[0].GetTargets()[0].GetServices()[0]
		if (len(s.GetAbout()) == 1) != (what == "an answer") || s.GetProtocol() != "ssh" {
			t.Errorf("%s: the service is %v", what, s)
		}
	}
}

// looker notes in which order it's called.
type looker struct {
	mu    sync.Mutex
	calls []string
}

func (l *looker) See(services []*enrichv1.Service) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "see")
	return services[0].GetPort() == 8
}

func (l *looker) Ask(context.Context, netip.Addr, []*enrichv1.Service) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, "ask")
}

// Nobody is asked before everything is known that a scan can find out about the device, at each of its addresses.
func TestQuestionsComeLast(t *testing.T) {
	t.Parallel()
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }
	for what, tt := range map[string]struct {
		change func(*network, *enrichv1.Job)
		want   string
	}{
		"everything could be tried": {func(*network, *enrichv1.Job) {}, "see see see see see see ask ask ask"},
		"an address is excluded":    {func(n *network, _ *enrichv1.Job) { n.hosts[addr(6)].refused = dial.Excluded }, "see see see see see"},
		"there's no way to one":     {func(n *network, _ *enrichv1.Job) { n.hosts[addr(6)].noRoute = true }, "see see see see see"},
		"a port couldn't be tried":  {func(n *network, _ *enrichv1.Job) { n.hosts[addr(6)].ports[10] = errLocal }, "see see see see see see"},
		"something takes every connection": {func(n *network, j *enrichv1.Job) {
			for p := range uint16(maxOpen + 10) {
				n.hosts[addr(6)].ports[3000+p] = nil
			}
			j.Profile.TcpPorts = append(j.Profile.TcpPorts, &enrichv1.PortRange{First: 3000, Last: 3000 + maxOpen + 9})
		}, "see see see see see see"},
	} {
		n := &network{hosts: map[netip.Addr]*host{}}
		var all []netip.Addr
		for i := 1; i <= 6; i++ { // more than are scanned at a time
			port := uint16(8 + i%2)
			n.hosts[addr(i)] = &host{ports: map[uint16]error{port: nil}, identify: plain}
			all = append(all, addr(i))
		}
		j := job(10, all...)
		tt.change(n, j)
		l := &looker{}
		found := map[string]int{}
		if err := Run(t.Context(), j, n, prober{n}, nil, l, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
			for _, target := range r.GetTargets() {
				found[string(target.GetIp())]++
			}
			return contract.CheckResult(r)
		}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := strings.Join(l.calls, " "); got != tt.want {
			t.Errorf("%s: %s, want %s", what, got, tt.want)
		}
		if len(found) != len(all) {
			t.Errorf("%s: there are results about %d addresses", what, len(found))
		}
	}
}

// opened notes what a camera is asked to do.
type opened struct {
	mu    sync.Mutex
	calls []string
}

func (o *opened) note(what string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls = append(o.calls, what)
}

func (o *opened) Take(context.Context, netip.Addr, []*enrichv1.Service) { o.note("pages") }

func (o *opened) Begun() *enrichv1.Looks { return nil }

func (o *opened) Look(context.Context, netip.Addr, []*enrichv1.Service) []*enrichv1.ScreenLook {
	o.note("screens")
	return nil
}

func (o *opened) Watch(context.Context, netip.Addr, []*enrichv1.Service) []*enrichv1.CameraLook {
	o.note("cameras")
	return nil
}

// Nobody takes pictures of machines and medical devices, or opens the pages of what could be one.
func TestNoPicturesOfMachines(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		open uint16 // how many other ports are
		port uint16
		want string
	}{
		"a computer":                      {0, 0, "pages screens cameras"},
		"a controller":                    {0, 502, ""},
		"an X-ray":                        {0, 104, ""},
		"a printer":                       {0, 515, "pages screens cameras"},
		"something that takes everything": {maxOpen + 10, 0, "screens cameras"},
	} {
		ports := map[uint16]error{80: nil}
		if tt.port > 0 {
			ports[tt.port] = nil
		}
		for p := range tt.open {
			ports[200+p] = nil
		}
		n := &network{hosts: map[netip.Addr]*host{one: {ports: ports, identify: plain}}}
		o := &opened{}
		if err := Run(t.Context(), job(1000, one), n, prober{n}, nil, nil, o, slog.New(slog.DiscardHandler), func(*enrichv1.Result) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(o.calls, " "); got != tt.want {
			t.Errorf("%s: %q, want %q", what, got, tt.want)
		}
	}
}

// Pictures are an extra. When there's no time for them, or something goes wrong, the ports still
// count.
func TestPictures(t *testing.T) {
	t.Parallel()
	for what, take := range map[string]camera{
		"a picture": func(_ context.Context, _ netip.Addr, services []*enrichv1.Service) {
			services[0].Screenshot = &enrichv1.Screenshot{UploadId: "u1", TakenAt: timestamppb.Now(), OcrText: "Sign in\x00" + strings.Repeat("x", contract.MaxOCR)}
		},
		"a picture without a time": func(_ context.Context, _ netip.Addr, services []*enrichv1.Service) {
			services[0].Screenshot = &enrichv1.Screenshot{UploadId: "u1", OcrText: "Sign in"}
		},
		"a crash":          func(context.Context, netip.Addr, []*enrichv1.Service) { panic("camera") },
		"no time for that": func(ctx context.Context, _ netip.Addr, _ []*enrichv1.Service) { <-ctx.Done() },
	} {
		n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{8: nil}, identify: plain}}}
		j := job(10, one)
		j.Profile.TimeLimit = durationpb.New(2 * time.Second)
		var got []*enrichv1.Result
		if err := Run(t.Context(), j, n, prober{n}, nil, nil, take, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
			got = append(got, r)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[1].GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE || len(got[0].GetTargets()[0].GetServices()) != 1 {
			t.Fatalf("%s: the results are %v", what, got)
		}
		service := got[0].GetTargets()[0].GetServices()[0]
		if service.GetProtocol() != "ssh" {
			t.Errorf("%s: the service is %v", what, service)
		}
		text := service.GetScreenshot().GetOcrText()
		if (text != "") != (what == "a picture") || len(text) > contract.MaxOCR || strings.Contains(text, "\x00") {
			t.Errorf("%s: the text has %d bytes", what, len(text))
		}
	}
}

// A near target that's behind a router isn't tried any further, and the result says why. Those that are on the
// worker's network are scanned like any other.
func TestNearTargets(t *testing.T) {
	t.Parallel()
	one, two := netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:5::7")
	n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{80: nil}, identify: plain}, two: {tooFar: true}}}
	j := job(100, one, two)
	j.Targets, j.NearTargets = nil, j.Targets
	results, _ := run(t, t.Context(), j, n)
	if got := results[len(results)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("the outcome is %v", got)
	}
	if s := summarize(t, results, one); len(s.attempted[tcp]) != 100 || s.open[tcp][80] == nil {
		t.Errorf("at the one that's near, it tried %d ports", len(s.attempted[tcp]))
	}
	refused := 0
	for _, r := range results {
		for _, target := range r.GetTargets() {
			if bytes.Equal(target.GetIp(), two.AsSlice()) {
				if refused++; target.GetRefusal() != enrichv1.TargetRefusal_TARGET_REFUSAL_TOO_FAR || target.GetTcp() != nil {
					t.Errorf("the one behind a router: %v", target)
				}
			}
		}
	}
	if refused != 1 {
		t.Errorf("there are %d results about the one behind a router", refused)
	}
}

// Further questions only go to ports that say nothing, once it's known what's on all the others.
func TestSilentPorts(t *testing.T) {
	t.Parallel()
	const redis, rdp, smb = enrichv1.Question_QUESTION_REDIS, enrichv1.Question_QUESTION_RDP, enrichv1.Question_QUESTION_SMB
	type answers = map[uint16]map[enrichv1.Question]*enrichv1.Service
	wordless := &enrichv1.Service{}
	answer := func(protocol string) *enrichv1.Service {
		return &enrichv1.Service{Protocol: protocol, Data: protocol + " 7.2"}
	}
	knows := func(port uint32, protocol string, questions ...enrichv1.Question) *enrichv1.KnownPort {
		return &enrichv1.KnownPort{Transport: tcp, Port: port, Protocol: protocol, Questions: questions}
	}
	elsewhere := knows(550, "redis", redis)
	elsewhere.At = [][]byte{{198, 51, 100, 9}}
	silent := speaks{at(tcp, 550): wordless}
	unknown := []*enrichv1.KnownPort{knows(550, "", redis, rdp)}
	asRedis := []*enrichv1.KnownPort{knows(550, "redis", redis)}
	says := func(s *enrichv1.Service) answers { return answers{550: {redis: s}} }
	for name, tt := range map[string]struct {
		device             speaks
		control1, control2 speaks
		more, controls     answers
		known              []*enrichv1.KnownPort
		found              string // what's on each port, and which questions are settled
		asked              string // what the device got on port 550
		control            string // and what a control did
	}{
		"it answers": {device: speaks{at(tcp, 80): page(200, "Hi"), at(tcp, 550): wordless}, more: says(answer("redis")),
			known: []*enrichv1.KnownPort{knows(80, "http", redis), knows(550, "", smb, redis, rdp)}, found: "550 redis [SMB REDIS RDP], 80 http []", asked: "550 usual, 550 smb, 550 redis"},
		"it doesn't":                        {device: silent, known: []*enrichv1.KnownPort{knows(550, "", smb, rdp)}, found: "550  [SMB RDP]", asked: "550 usual, 550 smb, 550 rdp"},
		"nothing says that it may be asked": {device: silent, known: []*enrichv1.KnownPort{knows(550, "")}, found: "550  []", asked: "550 usual"},
		"the port is new":                   {device: silent, known: []*enrichv1.KnownPort{knows(551, "", redis)}, found: "550  []", asked: "550 usual"},
		"a machine next to it":              {device: speaks{at(tcp, 502): wordless, at(tcp, 550): wordless}, known: unknown, found: "502  [], 550  []", asked: "550 usual"},
		"a printer's raw port":              {device: speaks{at(tcp, 515): wordless}, known: []*enrichv1.KnownPort{knows(515, "", redis)}, found: "515  []"},

		// What it was the last time comes in the second pass, and until then it's only listened to.
		"it's known":                       {device: silent, more: says(answer("redis")), known: asRedis, found: "550 redis [REDIS]", asked: "550 listen, 550 redis"},
		"it's known, and a machine is new": {device: speaks{at(tcp, 502): wordless, at(tcp, 550): wordless}, more: says(answer("redis")), known: asRedis, found: "502  [], 550  [] unfinished", asked: "550 listen"},
		"it's something else by now":       {device: speaks{at(tcp, 550): page(200, "Hi")}, known: asRedis, found: "550 http [REDIS]", asked: "550 listen, 550 redis, 550 usual"},
		"it's silent by now":               {device: silent, known: asRedis, found: "550  [REDIS]", asked: "550 listen, 550 redis, 550 usual"},
		"it says what nobody knows":        {device: silent, more: says(nil), known: asRedis, found: "550  [REDIS]", asked: "550 listen, 550 redis"},
		"it's that at another address":     {device: silent, more: says(answer("redis")), known: []*enrichv1.KnownPort{elsewhere}, found: "550  []", asked: "550 usual"},
		"it's asked that anyway":           {device: speaks{at(tcp, 637): answer("redis")}, known: []*enrichv1.KnownPort{knows(637, "redis", redis)}, found: "637 redis []"},

		"something else answers there as well": {device: silent, control1: silent, control2: silent, more: says(answer("redis")), controls: says(answer("redis")), known: unknown,
			found: "550 stands in", asked: "550 usual, 550 redis", control: "550 redis | 550 redis"},
		"something else gives another answer": {device: silent, control1: silent, control2: silent, more: says(answer("redis")), controls: says(answer("another")), known: unknown,
			found: "550 redis [REDIS RDP]", asked: "550 usual, 550 redis", control: "550 redis | "},
		"something else serves the page that came instead": {device: speaks{at(tcp, 550): page(200, "Hi")}, control1: speaks{at(tcp, 550): page(200, "Hi")}, control2: speaks{at(tcp, 550): page(200, "Hi")}, known: asRedis,
			found: "550 stands in", asked: "550 listen, 550 redis, 550 usual", control: "550 usual | 550 usual"},
		// Nobody knows what that is, so it gets nothing.
		"somebody has taken a control's address": {device: silent, control1: silent, more: says(answer("redis")), controls: says(answer("redis")), known: unknown,
			found: "550 redis [REDIS RDP]", asked: "550 usual, 550 redis"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := &network{hosts: map[netip.Addr]*host{one: tt.device.host(dial.ErrClosed), free1: tt.control1.host(dial.ErrSilent), free2: tt.control2.host(dial.ErrSilent)}}
			n.hosts[one].more, n.hosts[free1].more, n.hosts[free2].more = tt.more, tt.controls, tt.controls
			j := compareJob(free1, free2)
			j.KnownPorts, j.Profile.UdpProbes = tt.known, nil
			j.Profile.TcpPorts = append(j.Profile.TcpPorts, &enrichv1.PortRange{First: 637, Last: 637})
			j.Profile.FirstTcpPorts = contract.Ports(80, 550).Ranges() // what's sent early must not say that a port has nothing to say
			if err := contract.CheckJob(j); err != nil {
				t.Fatal(err)
			}
			var found []string
			if err := Run(t.Context(), j, n, prober{n}, &Controls{n, prober{n}, "w1", &Memory{}}, nil, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
				for _, target := range r.GetTargets() {
					found = nil
					for _, s := range target.GetServices() {
						var settled []string
						for _, q := range s.GetSettled() {
							settled = append(settled, strings.TrimPrefix(q.String(), "QUESTION_"))
						}
						found = append(found, fmt.Sprintf("%d %s %v%s", s.GetPort(), s.GetProtocol(), settled, map[bool]string{true: " unfinished"}[s.GetUnfinished()]))
					}
					for _, s := range target.GetStandIns() {
						found = append(found, fmt.Sprintf("%d stands in", s.GetPort()))
					}
				}
				return errors.Join(contract.CheckResult(r), contract.CheckAnswers(j, r))
			}); err != nil {
				t.Fatal(err)
			}
			slices.Sort(found)
			if got := strings.Join(found, ", "); got != tt.found {
				t.Errorf("found %s\nwant  %s", got, tt.found)
			}
			got := func(h *host) string {
				return strings.Join(slices.DeleteFunc(slices.Clone(h.got), func(s string) bool { return !strings.HasPrefix(s, "550 ") }), ", ")
			}
			if got := got(n.hosts[one]); got != tt.asked {
				t.Errorf("it was asked %s\nwant         %s", got, tt.asked)
			}
			if got := got(n.hosts[free1]) + " | " + got(n.hosts[free2]); got != cmp.Or(tt.control, " | ") {
				t.Errorf("the controls were asked %s, want %s", got, tt.control)
			}
		})
	}
}

// A port that's silent at two addresses is asked everything at one, and at the other just what got an answer. There's a limit
// to how many ports are asked in one scan.
func TestSilentPortsOfOneDevice(t *testing.T) {
	t.Parallel()
	const redis, smb = enrichv1.Question_QUESTION_REDIS, enrichv1.Question_QUESTION_SMB
	open := speaks{}
	j := job(600, one, two)
	for p := range uint16(20) {
		open[at(tcp, 200+p)] = &enrichv1.Service{}
		j.KnownPorts = append(j.KnownPorts, &enrichv1.KnownPort{Transport: tcp, Port: uint32(200 + p), Questions: []enrichv1.Question{smb, redis}})
	}
	n := &network{hosts: map[netip.Addr]*host{one: open.host(dial.ErrClosed), two: open.host(dial.ErrClosed)}}
	j.Profile.TcpPorts, j.Profile.UdpProbes = contract.Ports(portsFrom(200, 20)...).Ranges(), nil
	for _, h := range n.hosts {
		h.more = map[uint16]map[enrichv1.Question]*enrichv1.Service{203: {redis: {Protocol: "redis", Data: "x"}}}
	}
	if err := Run(t.Context(), j, n, prober{n}, nil, nil, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error { return contract.CheckAnswers(j, r) }); err != nil {
		t.Fatal(err)
	}
	further := func(h *host) []string {
		return slices.DeleteFunc(slices.Clone(h.got), func(s string) bool { return strings.HasSuffix(s, " usual") })
	}
	if got := len(further(n.hosts[two])); got != 2*maxSilent {
		t.Errorf("the first address got %d questions, want %d: %v", got, 2*maxSilent, n.hosts[two].got)
	}
	if got := strings.Join(further(n.hosts[one]), ", "); got != "203 redis" {
		t.Errorf("the second one was asked %s", got)
	}
}

// What's sent early doesn't say that a database has nothing to say, just because nobody has asked it yet.
func TestSilentPortsArentSentEarly(t *testing.T) {
	t.Parallel()
	const redis = enrichv1.Question_QUESTION_REDIS
	n := &network{hosts: map[netip.Addr]*host{one: speaks{at(tcp, 80): page(200, "Hi"), at(tcp, 550): {}}.host(dial.ErrClosed)}}
	n.hosts[one].more = map[uint16]map[enrichv1.Question]*enrichv1.Service{550: {redis: {Protocol: "redis", Data: "x"}}}
	j := compareJob()
	j.KnownPorts = []*enrichv1.KnownPort{{Transport: tcp, Port: 550, Protocol: "redis", Questions: []enrichv1.Question{redis}}}
	j.Profile.UdpProbes, j.Profile.FirstTcpPorts = nil, contract.Ports(80, 550).Ranges()
	var parts []string
	if err := Run(t.Context(), j, n, prober{n}, nil, nil, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
		for _, target := range r.GetTargets() {
			var list []string
			for _, s := range target.GetServices() {
				list = append(list, fmt.Sprintf("%d %s", s.GetPort(), s.GetProtocol()))
			}
			slices.Sort(list)
			parts = append(parts, strings.Join(list, ", "))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(parts, " | "); got != "80 http | 550 redis, 80 http" {
		t.Errorf("it sends %s", got)
	}
}

// The time can run out while a scan waits for a sign of life. Then nobody knows what the ports are that weren't tried any
// more, and one of a machine can be among them. So nobody is asked, and the scan isn't complete.
func TestNoQuestionsWithoutASignOfLife(t *testing.T) {
	t.Parallel()
	const redis = enrichv1.Question_QUESTION_REDIS
	for name, tt := range map[string]struct {
		stops  bool // for good
		ports  uint32
		atOnce uint32
		limit  time.Duration
		cancel time.Duration // somebody cancels it after that
		asks   bool
		wanted enrichv1.JobOutcome
	}{
		"it's there all the time":    {false, 999, 20, 10 * time.Minute, 0, true, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE},
		"it stops, and there's time": {true, 999, 20, 10 * time.Minute, 0, false, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT},
		// The first question for a sign of life comes after 10 seconds, and the next one a minute later.
		"it stops, and there's no time":                {true, 999, 20, 40 * time.Second, 0, false, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT},
		"it stops, one port at a time":                 {true, 999, 1, 40 * time.Second, 0, false, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT},
		"it stops, and every port has just been tried": {true, 570, 20, 40 * time.Second, 0, false, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT},
		"it stops, and somebody cancels the scan":      {true, 570, 20, 10 * time.Minute, 40 * time.Second, false, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				h := speaks{at(tcp, 80): page(200, "Lamp"), at(tcp, 550): {}}.host(dial.ErrClosed)
				h.more = map[uint16]map[enrichv1.Question]*enrichv1.Service{550: {redis: {Protocol: "redis", Data: "x"}}}
				n := &network{hosts: map[netip.Addr]*host{one: h}, delay: time.Millisecond}
				var tried atomic.Int32
				if tt.stops {
					h.instead = func() (error, bool) { return dial.ErrSilent, tried.Add(1) > 300 }
				}
				j := job(tt.ports, one)
				j.Profile.UdpProbes, j.Profile.TimeLimit, j.Profile.Concurrency = nil, durationpb.New(tt.limit), tt.atOnce
				j.Profile.FirstTcpPorts = contract.Ports(80, 550).Ranges() // these are open for sure
				j.KnownPorts = []*enrichv1.KnownPort{{Transport: tcp, Port: 550, Questions: []enrichv1.Question{redis}}}
				// With controls, the scan ends a bit before the job does, and there would be time for questions.
				j.Targets[0].Controls = compareJob(free1, free2).Targets[0].Controls
				for _, ip := range []netip.Addr{free1, free2} {
					n.hosts[ip] = speaks{}.host(dial.ErrSilent)
				}
				asked := false
				ask := asker(func(context.Context, netip.Addr, []*enrichv1.Service) { asked = true })
				var outcome enrichv1.JobOutcome
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if tt.cancel > 0 {
					time.AfterFunc(tt.cancel, func() { cancel(ErrCancelled) })
				}
				if err := Run(ctx, j, n, prober{n}, &Controls{n, prober{n}, "w1", &Memory{}}, ask, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
					outcome = max(outcome, r.GetOutcome())
					return contract.CheckAnswers(j, r)
				}); err != nil {
					t.Fatal(err)
				}
				further := slices.ContainsFunc(h.got, func(s string) bool { return s == "550 redis" })
				if asked != tt.asks || further != tt.asks {
					t.Errorf("the device was asked: %v, and its silent port: %v, after %d connections; want %v", asked, further, tried.Load(), tt.asks)
				}
				if outcome != tt.wanted {
					t.Errorf("the outcome is %v, want %v", outcome, tt.wanted)
				}
			})
		})
	}
}

// crashing has begun a look, and that's the last thing it did.
type crashing struct{ camera }

func (crashing) Take(context.Context, netip.Addr, []*enrichv1.Service) {}

func (crashing) Look(context.Context, netip.Addr, []*enrichv1.Service) []*enrichv1.ScreenLook {
	panic("crash")
}

func (crashing) Begun() *enrichv1.Looks { return &enrichv1.Looks{Screens: []uint32{5900}} }

// The last result of a run says which looks have begun, and no other does.
func TestTheEndSaysWhichLooksHaveBegun(t *testing.T) {
	t.Parallel()
	n := &network{hosts: map[netip.Addr]*host{one: {ports: map[uint16]error{80: nil}, identify: plain}}}
	for name, tt := range map[string]struct {
		camera Camera
		want   []uint32
	}{"nobody takes pictures": {}, "the look crashed": {crashing{}, []uint32{5900}}} {
		var all []*enrichv1.Result
		if err := Run(t.Context(), job(1000, one), n, prober{n}, nil, nil, tt.camera, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
			if err := contract.CheckResult(proto.CloneOf(r)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			all = append(all, r)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for i, r := range all {
			if last := i == len(all)-1; (r.GetLooks() != nil) != last || !slices.Equal(r.GetLooks().GetScreens(), tt.want) && last {
				t.Errorf("%s: result %d of %d says %v", name, i, len(all), r.GetLooks())
			}
		}
	}
	if Refuse(job(1000, one)).GetLooks() == nil {
		t.Error("whoever refuses a job doesn't say that no look has begun")
	}
}
