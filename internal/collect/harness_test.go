package collect

import (
	"context"
	"errors"
	"iter"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The property tests run a fixed set of seeds by default. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=50000 go test -run TestProperty ./internal/collect
//
// A failure prints its seed.
func seeds(t *testing.T, rounds uint64) iter.Seq[uint64] {
	t.Helper()
	first := uint64(0)
	for name, value := range map[string]*uint64{"PANOPTES_SEED_OFFSET": &first, "PANOPTES_SEED_ROUNDS": &rounds} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			*value = n
		}
	}
	return func(yield func(uint64) bool) {
		for i := range rounds {
			if !yield(first + i) {
				return
			}
		}
	}
}

func randomFor(seed uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, 1)) }

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func cidr(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func cidrs(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, cidr(s))
	}
	return out
}

func mac(last byte) macAddr { return macAddr{0x02, 0, 0x5e, 0, 0x53, last} }

const (
	testLink  = "vlan5"
	testSpace = "as1"
)

var eyeMAC = mac(0xee)

// testHost is an eye host with one attached network, 192.0.2.0/24, where it's 192.0.2.2.
func testHost() hostState {
	return hostState{links: []hostLink{
		{index: 1, name: "lo", kind: "device", ready: true, addrs: cidrs("127.0.0.1/8", "::1/128")},
		{
			index: 5, name: testLink, kind: "vlan", ready: true, mac: net.HardwareAddr(eyeMAC[:]),
			addrs: cidrs("192.0.2.2/24", "fe80::ee/64"),
		},
	}}
}

// A wire is a simulated link. It runs on the clock of a synctest bubble.
type wire struct {
	mu    sync.Mutex
	conns map[*wireConn]bool
	sent  []sentFrame // by the eye
	// hear is called with everything the eye sends, and can answer with deliver.
	hear func(frame []byte)
	// sendErr is what sending fails with.
	sendErr error
	dropped uint32
	joined  linkGroups
	events  []Event // that the engine reported
}

type sentFrame struct {
	frame []byte
	at    time.Time
}

type wireConn struct {
	wire   *wire
	vm     *bpf.VM
	frames chan []byte
	failed chan error
	closed chan struct{}
}

func (w *wire) open(_ hostLink, filter []bpf.Instruction) (linkConn, error) {
	vm, err := bpf.NewVM(filter)
	if err != nil {
		return nil, err
	}
	c := &wireConn{w, vm, make(chan []byte, 1<<16), make(chan error, 1), make(chan struct{})}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.conns == nil {
		w.conns = map[*wireConn]bool{}
	}
	w.conns[c] = true
	return c, nil
}

// searchPort is where answers to searches go in tests.
const searchPort = 40000

func (w *wire) report(e Event) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, e)
}

// taken returns the events that were reported since the last call.
func (w *wire) taken() []Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.events
	w.events = nil
	return out
}

// deliver brings a frame to the eye after a while.
func (w *wire) deliver(after time.Duration, frame []byte) {
	time.AfterFunc(after, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		for c := range w.conns {
			if n, err := c.vm.Run(frame); err == nil && n > 0 {
				c.frames <- slices.Clone(frame)
			}
		}
	})
}

// fail makes every open connection fail to receive.
func (w *wire) fail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for c := range w.conns {
		c.failed <- err
	}
}

func (c *wireConn) Send(frame []byte) error {
	w := c.wire
	w.mu.Lock()
	if w.sendErr != nil {
		defer w.mu.Unlock()
		return w.sendErr
	}
	w.sent = append(w.sent, sentFrame{slices.Clone(frame), time.Now()})
	hear := w.hear
	w.mu.Unlock()
	if hear != nil {
		hear(frame)
	}
	return nil
}

func (c *wireConn) Receive(buf []byte) (int, error) {
	select {
	case f := <-c.frames:
		return copy(buf, f), nil
	case err := <-c.failed:
		return 0, err
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *wireConn) Dropped() (uint32, error) {
	c.wire.mu.Lock()
	defer c.wire.mu.Unlock()
	return c.wire.dropped, nil
}

func (c *wireConn) Join(g linkGroups) error {
	c.wire.mu.Lock()
	defer c.wire.mu.Unlock()
	c.wire.joined = g
	return nil
}

func (c *wireConn) Close() error {
	c.wire.mu.Lock()
	defer c.wire.mu.Unlock()
	delete(c.wire.conns, c)
	close(c.closed)
	return nil
}

// An arpHost answers ARP requests for its addresses on a wire.
type arpHost struct {
	mac   macAddr
	ip    netip.Addr
	delay time.Duration
	deaf  int // how many requests it misses first
}

// arpHosts makes the wire answer for hosts. The test can change them between two runs.
func (w *wire) arpHosts(hosts ...*arpHost) {
	w.hear = func(frame []byte) {
		p, ok := parseARP(frame)
		if !ok || p.op != arpRequest {
			return
		}
		to := macAddr(frame)
		for _, h := range hosts {
			if h.ip != p.targetIP || to != broadcastMAC && to != h.mac {
				continue
			}
			if h.deaf > 0 {
				h.deaf--
				continue
			}
			w.deliver(h.delay, appendARP(nil, h.mac, p.senderMAC, arpPacket{
				op: arpReply, senderMAC: h.mac, senderIP: h.ip, targetMAC: p.senderMAC, targetIP: p.senderIP,
			}))
		}
	}
}

// asked returns the addresses that the eye sent ARP requests for, in order.
func (w *wire) asked() []netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []netip.Addr
	for _, s := range w.sent {
		if p, ok := parseARP(s.frame); ok && p.op == arpRequest {
			out = append(out, p.targetIP)
		}
	}
	return out
}

func (w *wire) sentAt() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []time.Time
	for _, s := range w.sent {
		out = append(out, s.at)
	}
	return out
}

// newTestEngine returns an engine on a simulated host and wire. Call it inside a bubble.
func newTestEngine(t testing.TB, w *wire, cfg Config) *Engine {
	t.Helper()
	e, err := New(Options{Guard: func() error { return nil }, Events: w.report})
	if err != nil {
		t.Fatal(err)
	}
	e.host = func() (hostState, error) { return testHost(), nil }
	e.openLink = w.open
	e.joinGroups = func(hostLink, protocols) (uint16, func(), error) { return searchPort, func() {}, nil }
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	return e
}

func attachedConfig(prefix string, exclude ...string) Config {
	return Config{
		Version:    7,
		Interfaces: []Interface{{Name: testLink, AddressSpaceID: testSpace}},
		Ranges: []Range{{
			ID: "r1", AddressSpaceID: testSpace, Prefix: cidr(prefix), Interface: testLink, Exclude: cidrs(exclude...),
		}},
	}
}

var (
	sweepJob   = Job{Method: envelopev1.Method_METHOD_ARP_SWEEP, Range: "r1"}
	refreshJob = Job{Method: envelopev1.Method_METHOD_ARP_REFRESH, Range: "r1"}
)

func mustRun(t testing.TB, e *Engine, job Job) *envelopev1.SnapshotChunk {
	t.Helper()
	res, err := e.Run(context.Background(), job)
	if err != nil {
		t.Fatalf("%v: %v", job, err)
	}
	return res.Snapshot
}

func mustComplete(t testing.TB, s *envelopev1.SnapshotChunk) {
	t.Helper()
	if !s.Header.Complete || len(s.Header.Errors) > 0 {
		t.Fatalf("the run wasn't complete: %v", s.Header.Errors)
	}
}

func wantIncomplete(t testing.TB, s *envelopev1.SnapshotChunk, code envelopev1.SnapshotErrorCode) {
	t.Helper()
	if s.Header.Complete || len(s.Header.Errors) == 0 || s.Header.Errors[0].Code != code {
		t.Fatalf("complete is %v, with errors %v; want an incomplete run because of %v",
			s.Header.Complete, s.Header.Errors, code)
	}
}

// checkRate checks that no stretch of time has more packets than the rate allows for it,
// and one burst. late is how much later than it was let through a packet may have been seen.
func checkRate(sent []time.Time, perSecond, burst int, late time.Duration) error {
	for i := range sent {
		for j := i; j < len(sent); j++ {
			stretch := sent[j].Sub(sent[i]) + late
			most := float64(burst) + stretch.Seconds()*float64(perSecond)
			if n := j - i + 1; float64(n) > most+1e-6 {
				return errors.New(strconv.Itoa(n) + " packets within " + stretch.String() +
					", and the rate allows " + strconv.FormatFloat(most, 'f', 1, 64))
			}
		}
	}
	return nil
}
