package scan

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// These are orders of events in which a whole block did harm, went on after it was stopped, or said that ports were tried
// although nobody knows. They run in synctest's time, so the pauses between two questions are the real ones.

var errStoppedHere = dial.ErrBlockStopped

// fragile is a made-up device, and everybody who connects to it.
type fragile struct {
	mu sync.Mutex
	// state says what a port does at a time: nil is open.
	state func(at time.Duration, port uint16) error
	// stop is what the rules say at a time.
	stop  func(at time.Duration) error
	begun time.Time
	// dialed is every connection that somebody tried, with who it was for.
	dialed []attempt
}

type attempt struct {
	at   time.Duration
	ip   netip.Addr
	port uint16
	sign bool
	by   string
}

func (h *fragile) now() time.Duration { return time.Since(h.begun) }

func (h *fragile) all() []attempt {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.dialed)
}

// since returns the connections that were tried after a moment.
func (h *fragile) since(at time.Duration) (out []attempt) {
	for _, a := range h.all() {
		if a.at > at {
			out = append(out, a)
		}
	}
	return out
}

// leftUnanswered reports whether the last question for a sign of life that had come to its end by then got no answer.
func (h *fragile) leftUnanswered(by time.Duration) (left bool) {
	for _, a := range h.all() {
		if !a.sign {
			continue
		}
		silent := errors.Is(h.state(a.at, a.port), dial.ErrSilent)
		if !silent || a.at+2*time.Second <= by { // that's how long a connection waits
			left = silent
		}
	}
	return left
}

// in returns how many connections there were to a range of ports.
func (h *fragile) in(first, last uint16) (n int) {
	for _, a := range h.all() {
		if a.port >= first && a.port <= last && !a.sign {
			n++
		}
	}
	return n
}

// line is one dialer to the host. The first phase and the block have one each.
type line struct {
	*fragile
	by    string
	block bool
}

func (l *line) Route(context.Context, netip.Addr) error { return nil }

func (l *line) Check(netip.Addr) error {
	if l.stop == nil {
		return nil
	}
	err := l.stop(l.now())
	if !l.block && (errors.Is(err, dial.ErrBlockStopped) || errors.Is(err, dial.ErrOutdated)) {
		return nil // that's only for blocks
	}
	return err
}

func (l *line) CheckBlock(ip netip.Addr) error { return (&line{l.fragile, l.by, true}).Check(ip) }

func (l *line) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	if err := l.Check(to.Addr()); err != nil {
		return nil, err
	}
	// 100 connections a second.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(100 * time.Millisecond):
	}
	if err := l.Check(to.Addr()); err != nil {
		return nil, err
	}
	at := l.now()
	l.mu.Lock()
	l.dialed = append(l.dialed, attempt{at, to.Addr(), to.Port(), ctx.Value(signOfLife{}) != nil, l.by})
	l.mu.Unlock()
	err := l.state(at, to.Port())
	if to.Addr() != netip.MustParseAddr("198.51.100.20") {
		err = dial.ErrSilent // nobody has the controls' addresses
	}
	switch {
	case errors.Is(err, dial.ErrSilent):
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
			return nil, err
		}
	case err != nil:
		return nil, err
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

// blockLine makes the scan use lines of its own for the block.
type blockLine struct{ line }

func (l *blockLine) ForBlock(*enrichv1.Job, func(uint16) bool) Block {
	d := &line{l.fragile, "block", true}
	return Block{Dialer: d, Prober: &voice{d}, Controls: &Controls{Dialer: d, Prober: &voice{d}, WorkerID: "w1", Memory: &Memory{}}}
}

// voice asks ports with as many connections as an HTTP question takes that turns into one over TLS.
type voice struct{ d Dialer }

func (v *voice) TCP(ctx context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service {
	_ = conn.Close()
	for range 3 {
		c, err := v.d.TCP(ctx, to)
		if err != nil {
			return &enrichv1.Service{Unfinished: true}
		}
		_ = c.Close()
	}
	return &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK"}
}

func (v *voice) Listen(_ context.Context, conn net.Conn, _ netip.AddrPort) *enrichv1.Service {
	_ = conn.Close()
	return &enrichv1.Service{}
}
func (*voice) Usual(uint16, enrichv1.Question) bool { return false }
func (*voice) More(context.Context, netip.AddrPort, []enrichv1.Question) contract.More {
	return contract.More{}
}
func (*voice) Named(context.Context, netip.AddrPort, string, bool) (*enrichv1.Service, error) {
	return nil, dial.ErrSilent
}
func (*voice) Site(context.Context, netip.AddrPort, string, bool) (*enrichv1.Site, string, error) {
	return nil, "", dial.ErrSilent
}
func (*voice) UDP(context.Context, netip.Addr, enrichv1.UdpProbe) (*enrichv1.Service, error) {
	return nil, dial.ErrSilent
}

const (
	blockFirst = 41000
	blockLast  = 41999
)

func orderJob(change ...func(*enrichv1.Job)) *enrichv1.Job {
	job := blockTestJob(netip.MustParseAddr("198.51.100.20"), &enrichv1.Block{
		Number: 4, StartPort: blockFirst, EndPort: blockLast, Rate: 50, Concurrency: 10, TimeLimit: durationpb.New(time.Hour),
	})
	for _, f := range change {
		f(job)
	}
	return job
}

func only(known ...uint16) func(*enrichv1.Job) {
	return func(job *enrichv1.Job) {
		job.Block.Only = true
		job.Profile.TcpPorts = nil
		for _, port := range known {
			job.KnownPorts = append(job.KnownPorts, &enrichv1.KnownPort{Transport: tcp, Port: uint32(port), Protocol: "http"})
		}
	}
}

// went is what a job came to.
type went struct {
	first, block []*enrichv1.Result
	took         time.Duration
}

func (w went) end(t *testing.T) *enrichv1.Result {
	t.Helper()
	if len(w.block) == 0 {
		t.Fatal("there's no result of the block")
	}
	return w.block[len(w.block)-1]
}

// stopped reports whether the block says that the device stopped answering, which counts as harm.
func (w went) stopped() bool {
	return slices.ContainsFunc(w.block, func(r *enrichv1.Result) bool {
		return slices.ContainsFunc(r.GetTargets(), (*enrichv1.TargetResult).GetStoppedAnswering)
	})
}

func (w went) ports() (attempted, open []uint16) {
	for _, r := range w.block {
		for _, target := range r.GetTargets() {
			ports, _ := contract.PortsIn(target.GetTcp().GetAttempted())
			attempted = append(attempted, ports.List()...)
			for _, s := range target.GetServices() {
				open = append(open, uint16(s.GetPort())) //nolint:gosec // a port
			}
		}
	}
	return attempted, open
}

// goes runs a job against a host. It has to be in a synctest bubble.
func goes(ctx context.Context, t *testing.T, h *fragile, job *enrichv1.Job) (w went) {
	t.Helper()
	if err := contract.CheckJob(job); err != nil {
		t.Fatal(err)
	}
	h.begun = time.Now()
	first := &blockLine{line{h, "first phase", false}}
	err := Run(ctx, job, first, &voice{first}, &Controls{Dialer: first, Prober: &voice{first}, WorkerID: "w1", Memory: &Memory{}}, nil, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)), func(r *enrichv1.Result) error {
			if err := errors.Join(contract.CheckResult(r), contract.CheckAnswers(job, r)); err != nil {
				t.Errorf("a result makes no sense: %v", err)
			}
			if r.GetBlock() {
				w.block = append(w.block, r)
			} else {
				w.first = append(w.first, r)
			}
			return nil
		})
	if err != nil {
		t.Error(err)
	}
	w.took = h.now()
	return w
}

func openAre(ports ...uint16) func(time.Duration, uint16) error {
	return func(_ time.Duration, port uint16) error {
		if slices.Contains(ports, port) {
			return nil
		}
		return dial.ErrClosed
	}
}

// inBlock is when the block has begun for sure.
const inBlock = 5 * time.Second

// ---------------------------------------------------------------- the first phase

func TestNoBlockAfterAFirstPhaseThatDidntEndWell(t *testing.T) {
	many := func(job *enrichv1.Job) { job.Profile.TcpPorts = []*enrichv1.PortRange{{First: 1, Last: 1000}} }
	for name, c := range map[string]struct {
		state func(time.Duration, uint16) error
		limit time.Duration
	}{
		"the device hangs": {state: func(at time.Duration, port uint16) error {
			if at > 3*time.Second {
				return dial.ErrSilent
			}
			return openAre(80)(at, port)
		}},
		"it runs out of time": {state: openAre(80), limit: 5 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: c.state}
				job := orderJob(many)
				if c.limit > 0 {
					job.Profile.TimeLimit = durationpb.New(c.limit)
				}
				w := goes(t.Context(), t, h, job)
				if got := w.first[len(w.first)-1].GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
					t.Fatalf("the first phase ended with %v", got)
				}
				if n := h.in(blockFirst, blockLast); n > 0 {
					t.Errorf("the block tried %d ports", n)
				}
				if got := w.end(t).GetOutcome(); got != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED || w.stopped() {
					t.Errorf("the block ended with %v, stopped answering: %v", got, w.stopped())
				}
			})
		})
	}
}

// ---------------------------------------------------------------- stops

// Whatever ends a block, nothing is sent to the device from then on, by nobody: no port, no question, no comparison, and
// nobody asks whether it's alive.
func TestNothingIsDialedAfterAStop(t *testing.T) {
	refused := &dial.RefusedError{Addr: netip.MustParseAddr("198.51.100.20"), Why: dial.Excluded}
	// The first phase takes seven seconds, most of them for the controls.
	quiet := func(at time.Duration, port uint16) error { // so it's between two questions whether it's alive
		if at > 9*time.Second {
			return dial.ErrSilent
		}
		return openAre(80)(at, port)
	}
	busy := openAre(80, 41003, 41007, 41011, 41100, 41101, 41102, 41200)
	controls := func(job *enrichv1.Job) {
		for i := range contract.MaxControls {
			job.Targets[0].Controls = append(job.Targets[0].Controls, &enrichv1.Control{Ip: netip.AddrFrom4([4]byte{198, 51, 100, byte(200 + i)}).AsSlice()})
		}
	}
	for name, why := range map[string]error{"blocks are off": errStoppedHere, "no word from the server": dial.ErrOutdated, "excluded": refused, "cancelled": ErrCancelled, "the worker ends": context.Canceled} {
		for doing, state := range map[string]func(time.Duration, uint16) error{"trying ports": busy, "waiting for a sign of life": quiet} {
			for _, at := range map[string][]time.Duration{"trying ports": {10234 * time.Millisecond, 13 * time.Second}, "waiting for a sign of life": {10234 * time.Millisecond, 29 * time.Second}}[doing] {
				t.Run(name+"/"+doing+"/"+at.String(), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						h := &fragile{state: state}
						ctx, cancel := context.WithCancelCause(t.Context())
						defer cancel(nil)
						if errors.Is(why, ErrCancelled) || errors.Is(why, context.Canceled) {
							time.AfterFunc(at, func() { cancel(why) })
						} else {
							h.stop = func(now time.Duration) error {
								if now >= at {
									return why
								}
								return nil
							}
						}
						w := goes(ctx, t, h, orderJob(controls))
						if late := h.since(at); len(late) > 0 {
							t.Errorf("%d connections after the stop, the last one %v later: %+v", len(late), late[len(late)-1].at-at, late[len(late)-1])
						}
						if w.took > at+2*time.Second {
							t.Errorf("the block ended %v after the stop", w.took-at)
						}
						// A stop is no harm by itself. But if the device had left a question unanswered by then, and answered none
						// after it, nobody knows whether it still works, whatever ended the block.
						harm := h.leftUnanswered(at)
						if doing == "trying ports" && harm || doing != "trying ports" && at > 20*time.Second && !harm {
							t.Fatalf("this isn't what the test is about: a question is unanswered: %v", harm)
						}
						if w.stopped() != harm {
							t.Errorf("stopped answering: %v, want %v", w.stopped(), harm)
						}
						end := w.end(t)
						if end.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
							t.Errorf("the block ended with %v", end.GetOutcome())
						}
						if want := errors.Is(why, dial.ErrBlockStopped) || errors.Is(why, dial.ErrOutdated); end.GetBlockStopped() != want {
							t.Errorf("block_stopped is %v", end.GetBlockStopped())
						}
						if want := errors.Is(why, context.Canceled) && !harm; end.GetGivenBack() != want {
							t.Errorf("given_back is %v", end.GetGivenBack())
						}
						// The piece that it was at isn't confirmed.
						if state(at, 80) != nil && end.GetBlockCoveredTo() >= blockFirst+499 {
							t.Errorf("it's covered to %d", end.GetBlockCoveredTo())
						}
					})
				})
			}
		}
	}
}

func TestABlockUsesItsOwnDialerForEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fragile{state: openAre(80, 41003, 41300)}
		job := orderJob()
		job.Targets[0].InPlace = []*enrichv1.InPlace{{Transport: tcp, Port: 41300}} // so it's compared
		for i := range contract.MaxControls {
			job.Targets[0].Controls = append(job.Targets[0].Controls, &enrichv1.Control{Ip: netip.AddrFrom4([4]byte{198, 51, 100, byte(200 + i)}).AsSlice()})
		}
		goes(t.Context(), t, h, job)
		begun, compared := false, 0
		for _, a := range h.all() {
			begun = begun || a.by == "block"
			if a.by != "block" && begun {
				t.Fatalf("after the block had begun, somebody else connected to %v:%d", a.ip, a.port)
			}
			if a.by == "block" && a.port == 41300 && a.ip != netip.MustParseAddr("198.51.100.20") {
				compared++
			}
		}
		if !begun || compared == 0 {
			t.Errorf("the block has begun: %v, and it was compared %d times", begun, compared)
		}
	})
}

// ---------------------------------------------------------------- signs of life

// A security system has enough, and refuses everything in the device's name.
func TestAnOpenPortThatIsRefusedIsNoSignOfLife(t *testing.T) {
	for name, change := range map[string]func(*enrichv1.Job){"after a first phase": func(*enrichv1.Job) {}, "by itself": only(79, 80)} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: func(at time.Duration, port uint16) error {
					if at > inBlock {
						return dial.ErrClosed
					}
					return openAre(80)(at, port)
				}}
				w := goes(t.Context(), t, h, orderJob(change))
				if end := w.end(t); !w.stopped() || end.GetBlockCoveredTo() >= blockFirst+499 {
					t.Errorf("stopped answering: %v, covered to %d", w.stopped(), end.GetBlockCoveredTo())
				}
			})
		})
	}
}

// Nothing was open at first, so a refused port was the sign of life. Once one is open, it's the only one that counts.
func TestAPortThatOpensInABlockReplacesTheRefusedOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fragile{state: func(at time.Duration, port uint16) error {
			if port == 41100 && at < 8*time.Second {
				return nil
			}
			return dial.ErrClosed
		}}
		w := goes(t.Context(), t, h, orderJob())
		if end := w.end(t); !w.stopped() || end.GetBlockCoveredTo() == blockLast {
			t.Errorf("stopped answering: %v, covered to %d", w.stopped(), end.GetBlockCoveredTo())
		}
	})
}

func TestWhatAnswersInPlaceOfADeviceIsNoSignOfLife(t *testing.T) {
	page := contract.Likeness(&enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK"}, netip.MustParseAddr("198.51.100.20"))
	inPlace := func(job *enrichv1.Job) {
		job.Targets[0].InPlace = []*enrichv1.InPlace{{WorkerId: "w1", Transport: tcp, Port: 80, Answers: [][]byte{page}}}
	}
	t.Run("a known port", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := &fragile{state: openAre(80)}
			w := goes(t.Context(), t, h, orderJob(only(80), inPlace))
			if n := h.in(blockFirst, blockLast); n > 0 || w.end(t).GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
				t.Errorf("the block tried %d ports, and ended with %v", n, w.end(t).GetOutcome())
			}
		})
	})
	t.Run("a port in the block", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := &fragile{state: func(_ time.Duration, port uint16) error {
				if port == 41005 {
					return nil
				}
				return dial.ErrSilent
			}}
			job := orderJob(only(), inPlace)
			job.Block.EyeSaw = true
			job.Targets[0].InPlace[0].Port = 41005
			w := goes(t.Context(), t, h, job)
			if end := w.end(t); end.GetBlockCoveredTo() != 0 || h.in(blockFirst+250, blockLast) > 0 {
				t.Errorf("covered to %d, and %d ports after the first piece", end.GetBlockCoveredTo(), h.in(blockFirst+250, blockLast))
			}
		})
	})
}

// An eye saw it a while ago, and it answers nothing. Nobody knows whether it's still there, or has hung.
func TestNothingIsConfirmedWithoutASignOfLife(t *testing.T) {
	saw := func(job *enrichv1.Job) { job.Block.EyeSaw = true }
	t.Run("silent", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := &fragile{state: func(time.Duration, uint16) error { return dial.ErrSilent }}
			w := goes(t.Context(), t, h, orderJob(only(), saw))
			end := w.end(t)
			if end.GetBlockCoveredTo() != 0 || end.GetBlockTriedTo() != blockFirst+249 || end.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT || w.stopped() {
				t.Errorf("covered to %d, tried to %d, %v, stopped answering: %v", end.GetBlockCoveredTo(), end.GetBlockTriedTo(), end.GetOutcome(), w.stopped())
			}
			if n := h.in(blockFirst+250, blockLast); n > 0 {
				t.Errorf("%d ports were tried after a piece without a sign of life", n)
			}
			if attempted, _ := w.ports(); len(attempted) > 0 {
				t.Errorf("it says that %d ports were tried", len(attempted))
			}
		})
	})
	t.Run("nothing left to try", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := &fragile{state: func(time.Duration, uint16) error { return dial.ErrSilent }}
			w := goes(t.Context(), t, h, orderJob(only(), saw, func(job *enrichv1.Job) {
				job.Block.SkipPorts = []*enrichv1.PortRange{{First: blockFirst, Last: blockLast}}
			}))
			if got := w.end(t).GetBlockCoveredTo(); got != 0 {
				t.Errorf("covered to %d", got)
			}
		})
	})
	t.Run("one port answers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := &fragile{state: func(_ time.Duration, port uint16) error {
				if port == 41100 {
					return nil
				}
				return dial.ErrSilent
			}}
			w := goes(t.Context(), t, h, orderJob(only(), saw))
			if end := w.end(t); end.GetBlockCoveredTo() != blockLast || end.GetBlockUnchecked() {
				t.Errorf("covered to %d, unchecked: %v", end.GetBlockCoveredTo(), end.GetBlockUnchecked())
			}
		})
	})
}

// ---------------------------------------------------------------- machines and printers

func TestAMachinesPortEndsABlock(t *testing.T) {
	for name, port := range map[string]uint16{"controller": 48898, "printer": 6101, "adapter": 4001} {
		for how, change := range map[string]func(*enrichv1.Job){"after a first phase": func(*enrichv1.Job) {}, "by itself": only(80)} {
			t.Run(name+"/"+how, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := port - port%1000
					h := &fragile{state: openAre(80, port)}
					w := goes(t.Context(), t, h, orderJob(change, func(job *enrichv1.Job) {
						job.Block.Number, job.Block.StartPort, job.Block.EndPort = 0, uint32(start), uint32(start+999)
					}))
					var opened time.Duration
					after := 0
					for _, a := range h.all() {
						switch {
						case a.port == port && opened == 0:
							opened = a.at
						case opened > 0 && a.at > opened:
							after++
						}
					}
					if opened == 0 {
						t.Fatal("it never got to the port")
					}
					if after > 0 {
						t.Errorf("%d connections after the port turned up", after)
					}
					end := w.end(t)
					if end.GetBlockEndedByPort() != uint32(port) || end.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT || w.stopped() {
						t.Errorf("ended by port %d, with %v, stopped answering: %v", end.GetBlockEndedByPort(), end.GetOutcome(), w.stopped())
					}
					if _, open := w.ports(); !slices.Contains(open, port) {
						t.Errorf("the port isn't in the results: %v", open)
					}
				})
			})
		}
	}
}

// What was there once can be there again: a controller refuses while its only connection is taken.
func TestAKnownMachineGetsNoBlockByItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fragile{state: openAre(80)}
		w := goes(t.Context(), t, h, orderJob(only(80), func(job *enrichv1.Job) {
			job.KnownPorts = append(job.KnownPorts, &enrichv1.KnownPort{Transport: tcp, Port: 502})
		}))
		if len(h.all()) > 0 || w.end(t).GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
			t.Errorf("%d connections, and it ended with %v", len(h.all()), w.end(t).GetOutcome())
		}
	})
}

// ---------------------------------------------------------------- what the results say

func TestARefusedBlockSaysWhatItWas(t *testing.T) {
	job := orderJob(only(80))
	r := Refuse(job)
	if !r.GetBlock() || r.GetBlockNumber() != 4 || r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
		t.Errorf("got %v", r)
	}
	if err := errors.Join(contract.CheckResult(r), contract.CheckAnswers(job, r)); err != nil {
		t.Error(err)
	}
	if r := Refuse(orderJob()); r.GetBlock() {
		t.Error("a job with a first phase was refused as a block")
	}
}

func TestEveryPartNamesTheBlocksAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fragile{state: openAre(80)}
		w := goes(t.Context(), t, h, orderJob())
		w.end(t)
		for _, r := range w.block {
			if ip, ok := contract.Addr(r.GetBlockIp()); !ok || ip != netip.MustParseAddr("198.51.100.20") {
				t.Errorf("part %d has the address %v", r.GetPart(), r.GetBlockIp())
			}
		}
	})
}

// The time limit isn't the device's fault.
func TestABlockThatRunsOutOfTimeIsNoHarm(t *testing.T) {
	for name, hangs := range map[string]bool{"the device is well": false, "the device had left a question unanswered": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: func(at time.Duration, port uint16) error {
					if hangs && at > 5*time.Second {
						return dial.ErrSilent
					}
					return openAre(80)(at, port)
				}}
				limit := 8 * time.Second
				if hangs {
					limit = 30 * time.Second // the third question would come after 70
				}
				w := goes(t.Context(), t, h, orderJob(func(job *enrichv1.Job) { job.Block.TimeLimit = durationpb.New(limit) }))
				if w.stopped() != hangs || w.end(t).GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
					t.Errorf("stopped answering: %v, %v", w.stopped(), w.end(t).GetOutcome())
				}
			})
		})
	}
}

// The first of two ports leaves the question unanswered, and the stop comes before the second one can say anything.
func TestAStopBetweenTwoPortsOfOneQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fragile{state: func(at time.Duration, port uint16) error {
			if at > 5*time.Second {
				return dial.ErrSilent
			}
			return openAre(80, 443)(at, port)
		}}
		h.stop = func(time.Duration) error {
			for _, a := range h.all() {
				if a.sign && a.at > 5*time.Second && h.now() >= a.at+2500*time.Millisecond {
					return dial.ErrOutdated
				}
			}
			return nil
		}
		w := goes(t.Context(), t, h, orderJob())
		if end := w.end(t); !w.stopped() || !end.GetBlockStopped() {
			t.Errorf("stopped answering: %v, stopped: %v", w.stopped(), end.GetBlockStopped())
		}
	})
}

// A question that got no answer is forgotten once the device has answered another.
func TestADeviceThatWasBusyForAMomentIsNotHarmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fragile{state: func(at time.Duration, port uint16) error {
			if port == 80 && at > 3*time.Second && at < 9*time.Second { // there's a question every 2.6 seconds
				return dial.ErrSilent
			}
			return openAre(80)(at, port)
		}}
		var answered atomic.Bool
		h.stop = func(at time.Duration) error { // right after the first answer that comes after a missed question
			missed := false
			for _, a := range h.all() {
				switch {
				case a.sign && h.state(a.at, a.port) != nil:
					missed = true
				case a.sign && missed && at > a.at+200*time.Millisecond:
					answered.Store(true)
					return dial.ErrBlockStopped
				}
			}
			return nil
		}
		if w := goes(t.Context(), t, h, orderJob()); !answered.Load() || w.stopped() || !w.end(t).GetBlockStopped() {
			t.Errorf("it answered after a missed question: %v, stopped answering: %v, and it ended with %v", answered.Load(), w.stopped(), w.end(t))
		}
	})
}

// ---------------------------------------------------------------- bans

// The device had open ports the last time, and now everything is refused, or silent. Most likely that's a security system that
// has had enough of the worker. So a refused port is no sign of the device, and there's no block.
func TestNoBlockIfNoneOfTheKnownPortsIsOpen(t *testing.T) {
	knows := func(ports ...uint32) func(*enrichv1.Job) {
		return func(job *enrichv1.Job) {
			for _, port := range ports {
				job.KnownPorts = append(job.KnownPorts, &enrichv1.KnownPort{Transport: tcp, Port: port, Protocol: "http"})
			}
		}
	}
	first, second := netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("2001:db8::20")
	for name, c := range map[string]struct {
		change []func(*enrichv1.Job)
		state  func(time.Duration, uint16) error
		tries  bool
	}{
		"everything is refused after a first phase": {[]func(*enrichv1.Job){knows(80, 443)}, openAre(), false},
		"by itself":                            {[]func(*enrichv1.Job){only(80, 443)}, openAre(), false},
		"by itself, and an eye has seen it":    {[]func(*enrichv1.Job){only(80, 443), func(job *enrichv1.Job) { job.Block.EyeSaw = true }}, func(time.Duration, uint16) error { return dial.ErrSilent }, false},
		"one of them is still open":            {[]func(*enrichv1.Job){knows(80, 443)}, openAre(443), true},
		"one of them is still open, by itself": {[]func(*enrichv1.Job){only(80, 443)}, openAre(443), true},
		"none was ever open":                   {nil, openAre(), true},
		"only UDP is known": {[]func(*enrichv1.Job){func(job *enrichv1.Job) {
			job.KnownPorts = []*enrichv1.KnownPort{{Transport: enrichv1.Transport_TRANSPORT_UDP, Port: 53}}
		}}, openAre(), true},
		"the only one is an SSH server on a machine's port": {[]func(*enrichv1.Job){func(job *enrichv1.Job) {
			job.Block.Only, job.Profile.TcpPorts = true, nil
			job.KnownPorts = []*enrichv1.KnownPort{{Transport: tcp, Port: 2222, Protocol: "ssh"}}
		}}, openAre(2222), true},
		"they're known at another address": {[]func(*enrichv1.Job){func(job *enrichv1.Job) {
			job.Targets = append(job.Targets, &enrichv1.Target{Ip: second.AsSlice(), Generation: 1})
			job.KnownPorts = []*enrichv1.KnownPort{{Transport: tcp, Port: 80, At: [][]byte{second.AsSlice()}}}
		}}, openAre(), true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: c.state}
				w := goes(t.Context(), t, h, orderJob(c.change...))
				if n := h.in(blockFirst, blockLast); n > 0 != c.tries {
					t.Errorf("the block tried %d ports", n)
				}
				if refused := w.end(t).GetOutcome() == enrichv1.JobOutcome_JOB_OUTCOME_REFUSED; refused == c.tries || w.stopped() {
					t.Errorf("the block ended with %v, stopped answering: %v", w.end(t).GetOutcome(), w.stopped())
				}
				if got := w.end(t).GetBlockIp(); c.tries && !slices.Equal(got, first.AsSlice()) {
					t.Errorf("the block was for %v", got)
				}
			})
		})
	}
}

// If the worker is stopped at that moment, the job mustn't go back to the bus: the device would be hit again at once.
func TestABlockThatDidHarmIsntGivenBack(t *testing.T) {
	for name, state := range map[string]func(time.Duration, uint16) error{
		"stopped answering": func(at time.Duration, port uint16) error {
			if at > inBlock {
				return dial.ErrSilent
			}
			return openAre(80)(at, port)
		},
		"a controller": openAre(80, 48898),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: state}
				job := orderJob()
				if name == "a controller" {
					job.Block.StartPort, job.Block.EndPort = 48000, 48999
				}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				blockTools := &blockLine{line{h, "first phase", false}}
				h.begun = time.Now()
				var end *enrichv1.Result
				if err := Run(ctx, job, blockTools, &voice{blockTools}, nil, nil, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
					if r.GetBlock() {
						cancel(context.Canceled) // while the first of its results is on its way
						end = r
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if end.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT || end.GetGivenBack() {
					t.Errorf("it ended with %v, given back: %v", end.GetOutcome(), end.GetGivenBack())
				}
			})
		})
	}
}

// Once a device has hung, nobody compares what was found before. A port that nobody could tell the owner of isn't covered.
func TestNothingIsComparedOnceADeviceHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fragile{state: func(at time.Duration, port uint16) error {
			if at > 12*time.Second {
				return dial.ErrSilent
			}
			return openAre(80, 41003)(at, port)
		}}
		w := goes(t.Context(), t, h, orderJob(func(job *enrichv1.Job) {
			job.Targets[0].InPlace = []*enrichv1.InPlace{{Transport: tcp, Port: 41003}}
			for i := range contract.MaxControls {
				job.Targets[0].Controls = append(job.Targets[0].Controls, &enrichv1.Control{Ip: netip.AddrFrom4([4]byte{198, 51, 100, byte(200 + i)}).AsSlice()})
			}
		}))
		all := h.all()
		if last := all[len(all)-1]; !w.stopped() || !last.sign {
			t.Errorf("stopped answering: %v, and the last connection was %+v", w.stopped(), last)
		}
		if got := w.end(t).GetBlockCoveredTo(); got != 41002 {
			t.Errorf("covered to %d, want the port before the one that nobody could compare", got)
		}
	})
}

// ---------------------------------------------------------------- a quarter of the pace

// After harm, a device gets a quarter of the pace, and that's when it matters most that somebody notices. A piece takes 100 seconds then if
// nothing answers. If the server is gone after 75, or somebody cancels, the block ends without anybody having asked, and it's no harm.
func TestAHangIsNoticedAtAQuarterOfThePace(t *testing.T) {
	t.Parallel()
	const hangs = 11 * time.Second // two pieces have been confirmed, and the third one has just begun
	for name, end := range map[string]error{"nothing else happens": nil, "the server is gone, too": dial.ErrOutdated} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: func(at time.Duration, port uint16) error {
					if at >= hangs {
						return dial.ErrSilent
					}
					return openAre(443)(at, port)
				}, stop: func(at time.Duration) error {
					if at >= hangs+75*time.Second {
						return end
					}
					return nil
				}}
				w := goes(t.Context(), t, h, orderJob(only(443), func(job *enrichv1.Job) {
					job.Block.StartPort, job.Block.EndPort, job.Block.Rate, job.Block.Concurrency = 41000, 50361, 12, 5
				}))
				before := slices.ContainsFunc(h.all(), func(a attempt) bool { return a.sign && a.at > time.Second && a.at < hangs-500*time.Millisecond })
				if !before {
					t.Fatal("it hung before its first sign of life, which is another test's")
				}
				if !w.stopped() {
					t.Error("nobody has noticed")
				}
				// Sixty ports are silent, five at a time and each for two seconds, and then somebody asks. Nothing new is tried until there's an answer.
				if n := len(slices.DeleteFunc(h.since(hangs), func(a attempt) bool { return a.sign })); n > earlySilentCheck+2*5 {
					t.Errorf("it has got %d more connections", n)
				}
			})
		})
	}
}
